const std = @import("std");
const assert = std.debug.assert;
const mem = std.mem;
const Io = std.Io;
const Certificate = std.crypto.Certificate;

const Cipher = @import("cipher.zig").Cipher;
const CipherSuite = @import("cipher.zig").CipherSuite;
const cipher_suites = @import("cipher.zig").cipher_suites;
const max_cleartext_len = @import("cipher.zig").max_cleartext_len;

const Transcript = @import("transcript.zig").Transcript;
const record = @import("record.zig");
const Record = record.Record;
const PrivateKey = @import("PrivateKey.zig");
const proto = @import("protocol.zig");

const common = @import("handshake_common.zig");
const CertificateBuilder = common.CertificateBuilder;
const CertificateParser = common.CertificateParser;
const DhKeyPair = common.DhKeyPair;
const CertKeyPair = common.CertKeyPair;
const cert = common.cert;

const log = std.log.scoped(.tls);

pub const Options = struct {
    rng: std.Random,

    /// Server authentication. If null server will not send Certificate and
    /// CertificateVerify message.
    auth: ?*CertKeyPair,

    /// If not null server will request client certificate. If auth_type is
    /// .request empty client certificate message will be accepted.
    /// Client certificate will be verified with root_ca certificates.
    client_auth: ?ClientAuth = null,

    /// List of supported tls 1.3 cipher suites
    cipher_suites: []const CipherSuite = cipher_suites.tls13,

    /// ALPN protocol names supported by the server, in preference order.
    /// If empty, no ALPN extension is sent in the response.
    alpn_protocols: []const []const u8 = &.{},

    now: Io.Timestamp,

    /// Require the peer to send close_notify before closing the transport.
    /// Without this, a close at a record boundary is a clean end of stream.
    ///
    /// An EOF in the middle of a record is always an error, either way.
    strict_close_notify: bool = false,
};

pub const ClientAuth = struct {
    /// Set of root certificate authorities that server use when verifying
    /// client certificates.
    root_ca: cert.Bundle,

    auth_type: Type = .require,

    pub const Type = enum {
        /// Client certificate will be requested during the handshake, but does
        /// not require that the client send any certificates.
        request,
        /// Client certificate will be requested during the handshake, and client
        /// has to send valid certificate.
        require,
    };
};

pub const Handshake = struct {
    // public key len: x25519 = 32, secp256r1 = 65, secp384r1 = 97
    const max_pub_key_len = 98;
    const supported_named_groups = &[_]proto.NamedGroup{ .x25519, .secp256r1, .secp384r1 };

    /// Underlying network connection stream reader/writer pair.
    input: *Io.Reader,
    output: *Io.Writer,

    server_random: [32]u8 = undefined,
    client_random: [32]u8 = undefined,
    legacy_session_id_buf: [32]u8 = undefined,
    legacy_session_id: []u8 = &.{},
    cipher_suite: CipherSuite = @fromBackingInt(@intCast(0)),
    signature_scheme: proto.SignatureScheme = @fromBackingInt(@intCast(0)),
    named_group: proto.NamedGroup = @fromBackingInt(@intCast(0)),
    client_pub_key_buf: [max_pub_key_len]u8 = undefined,
    client_pub_key: []u8 = &.{},
    server_pub_key_buf: [max_pub_key_len]u8 = undefined,
    server_pub_key: []u8 = &.{},

    cipher: Cipher = undefined,
    transcript: Transcript = .{},
    /// ALPN protocol selected during handshake.
    alpn_protocol: ?[]const u8 = null,

    const Self = @This();

    /// Tells the peer why we are failing, when the failure is ours to report.
    ///
    /// Sending errors are propagated, not swallowed. Their real cause is
    /// recorded on the caller's writer and can be `error.Canceled`; dropping
    /// it would lose a cancellation. A dead transport also outranks the
    /// protocol error it would have replaced, since the peer will never see
    /// the alert anyway.
    fn writeAlert(h: *Self, cph: ?*Cipher, err: anyerror) !void {
        const cleartext = proto.alertForLocalError(err) orelse return;
        if (cph) |c| {
            const ciphertext = try c.encrypt(h.output.unusedCapacitySlice(), .alert, &cleartext);
            h.output.advance(ciphertext.len);
        } else {
            const alert = record.header(.alert, 2) ++ cleartext;
            try h.output.writeAll(&alert);
        }
        try h.output.flush();
    }

    pub fn handshake(h: *Self, opt: Options) !Cipher {
        h.initKeys(opt);

        h.readClientHello(opt.cipher_suites, opt.alpn_protocols) catch |err| {
            try h.writeAlert(null, err);
            return err;
        };
        h.transcript.use(h.cipher_suite.hash());

        h.serverFlight(opt) catch |err| {
            try h.writeAlert(null, err);
            return err;
        };
        try h.output.flush();

        h.clientFlight2(opt) catch |err| {
            // writeAlert stays quiet when the client is the one that failed.
            try h.writeAlert(&h.cipher, err);
            return err;
        };
        return h.cipher;
    }

    fn initKeys(h: *Self, opt: Options) void {
        opt.rng.bytes(&h.server_random);
        if (opt.auth) |a| {
            // required signature scheme in client hello
            h.signature_scheme = a.key.signature_scheme;
        }
    }

    fn clientFlight1(h: *Self, opt: Options) !void {
        try h.readClientHello(opt.cipher_suites, opt.alpn_protocols);
        h.transcript.use(h.cipher_suite.hash());
    }

    fn clientFlight2(h: *Self, opt: Options) !void {
        // calculate application cipher before updating transcript in readClientFlight2
        const application_secret = h.transcript.applicationSecret();
        const app_cipher = try Cipher.initTls13(h.cipher_suite, application_secret, .server);
        // set application cipher instead of EndOfStream error
        h.readClientFlight2(opt) catch |err| {
            if (err != error.EndOfStream and err != error.InputBufferUndersize) {
                // don't change on short reads: https://github.com/ianic/tls.zig/commit/2f3f23485e01e4be8219c4a1ceda01ed961da61d
                h.cipher = app_cipher;
            }
            return err;
        };
        h.cipher = app_cipher;
    }

    fn serverFlight(h: *Self, opt: Options) !void {
        var w: record.Writer = .initFromIo(h.output);

        const shared_key = brk: {
            var seed: [DhKeyPair.seed_len]u8 = undefined;
            opt.rng.bytes(&seed);
            var kp = try DhKeyPair.init(seed, &[_]proto.NamedGroup{h.named_group});
            h.server_pub_key = try common.dupe(&h.server_pub_key_buf, try kp.publicKey(h.named_group));
            break :brk try kp.sharedKey(h.named_group, h.client_pub_key);
        };
        {
            const hello = try h.makeServerHello(&w);
            h.transcript.update(hello[record.header_len..]);
        }
        {
            const handshake_secret = h.transcript.handshakeSecret(shared_key);
            h.cipher = try Cipher.initTls13(h.cipher_suite, handshake_secret, .server);
        }
        try w.record(.change_cipher_spec, &[_]u8{1});
        {
            var hw = try w.writerAdvance(record.header_len);
            if (h.alpn_protocol) |selected| {
                // EncryptedExtensions with ALPN
                // Build the extensions payload first
                const proto_len: u16 = @intCast(selected.len);
                const alpn_ext_len = 2 + 2 + 2 + 1 + proto_len; // ext_type(2) + ext_len(2) + list_len(2) + proto_len_byte(1) + proto
                const ee_header_pos = try hw.skip(4); // handshake header placeholder
                try hw.int(u16, alpn_ext_len); // extensions length
                try hw.alpn(&.{selected});
                var hdr_w = hw.writerAt(ee_header_pos);
                try hdr_w.handshakeRecordHeader(.encrypted_extensions, hw.pos() - ee_header_pos - 4);
            } else {
                try hw.handshakeRecord(.encrypted_extensions, &[_]u8{ 0, 0 });
            }
            h.transcript.update(hw.buffered());
            try h.writeEncrypted(&w, hw.buffered());
        }
        if (opt.client_auth) |_| { // Certificate request
            var hw = try w.writerAdvance(record.header_len);
            try makeCertificateRequest(&hw);
            h.transcript.update(hw.buffered());
            try h.writeEncrypted(&w, hw.buffered());
        }
        if (opt.auth) |auth| {
            const cb = CertificateBuilder{
                .rng = opt.rng,
                .cert_key_pair = auth,
                .transcript = &h.transcript,
                .side = .server,
            };
            { // Certificate
                var hw = try w.writerAdvance(record.header_len);
                try cb.makeCertificate(&hw);
                h.transcript.update(hw.buffered());
                try h.writeEncrypted(&w, hw.buffered());
            }
            { // Certificate verify
                var hw = try w.writerAdvance(record.header_len);
                try cb.makeCertificateVerify(&hw);
                h.transcript.update(hw.buffered());
                try h.writeEncrypted(&w, hw.buffered());
            }
        }
        { // Finished
            var hw = try w.writerAdvance(record.header_len);
            try hw.handshakeRecord(.finished, h.transcript.serverFinishedTls13());
            h.transcript.update(hw.buffered());
            try h.writeEncrypted(&w, hw.buffered());
        }

        h.output.advance(w.buffered().len);
    }

    fn readClientFlight2(h: *Self, opt: Options) !void {
        // buffer for decrypted handshake records
        var cleartext_buffer: [max_cleartext_len]u8 = undefined;
        // cleartext writer
        var cw = Io.Writer.fixed(&cleartext_buffer);

        var handshake_state: proto.Handshake = .finished;
        var crt_parser: CertificateParser = undefined;
        if (opt.client_auth) |client_auth| {
            crt_parser = .{
                .root_ca = client_auth.root_ca,
                .host = "",
                .now_sec = opt.now.toSeconds(),
            };
            handshake_state = .certificate;
        }

        outer: while (true) {
            const rec = try Record.read(h.input);
            if (rec.protocol_version != .tls_1_2 and rec.content_type != .alert)
                return error.TlsProtocolVersion;

            switch (rec.content_type) {
                .change_cipher_spec => {
                    if (rec.payload.len != 1) return error.TlsUnexpectedMessage;
                },
                .application_data => {
                    const content_type, const cleartext = try h.cipher.decrypt(cw.unusedCapacitySlice(), rec);
                    cw.advance(cleartext.len);

                    var d = record.Decoder.init(content_type, cw.buffered());
                    try d.expectContentType(.handshake);
                    while (!d.eof()) {
                        const handshake_type = try d.decode(proto.Handshake);
                        const length = try d.decode(u24);

                        if (length > max_cleartext_len)
                            return error.TlsRecordOverflow;
                        if (length > d.rest().len)
                            continue :outer; // fragmented handshake into multiple records

                        defer {
                            h.transcript.update(d.payload[0..d.idx]);
                            _ = cw.consume(d.idx);
                            d = record.Decoder.init(content_type, cw.buffered());
                        }

                        if (handshake_state != handshake_type)
                            return error.TlsUnexpectedMessage;

                        switch (handshake_type) {
                            .certificate => {
                                if (length == 4) {
                                    // got empty certificate message
                                    if (opt.client_auth.?.auth_type == .require)
                                        return error.TlsCertificateRequired;
                                    try d.skip(length);
                                    handshake_state = .finished;
                                } else {
                                    try crt_parser.parseCertificate(&d, .tls_1_3);
                                    handshake_state = .certificate_verify;
                                }
                            },
                            .certificate_verify => {
                                try crt_parser.parseCertificateVerify(&d);
                                crt_parser.verifySignature(h.transcript.clientCertificateVerify()) catch |err| return switch (err) {
                                    error.TlsUnknownSignatureScheme => error.TlsIllegalParameter,
                                    else => error.TlsDecryptError,
                                };
                                handshake_state = .finished;
                            },
                            .finished => {
                                const actual = try d.slice(length);
                                const expected = h.transcript.clientFinishedTls13();
                                if (!mem.eql(u8, expected, actual))
                                    return if (expected.len == actual.len)
                                        error.TlsDecryptError
                                    else
                                        error.TlsDecodeError;
                                return;
                            },
                            else => return error.TlsUnexpectedMessage,
                        }
                    }
                },
                .alert => {
                    var d = record.Decoder.init(rec.content_type, rec.payload);
                    return d.raiseAlert();
                },
                else => return error.TlsUnexpectedMessage,
            }
        }
    }

    /// Write encrypted handshake message into `w` Cleartext and write buffer
    /// `w.unused()` are reusing same buffer. Cleartext is written 5 bytes ahead
    /// (record header len) from w.unused() position to avoid memcopy in the
    /// encrypt. Encrypt will add tls record head in first 5 bytes, encrypt
    /// cleartext and add hmac at end.
    fn writeEncrypted(h: *Self, w: *record.Writer, cleartext: []const u8) !void {
        const ciphertext = try h.cipher.encrypt(w.unused(), .handshake, cleartext);
        w.advance(ciphertext.len);
    }

    fn makeServerHello(h: *Self, w: *record.Writer) ![]const u8 {
        const header_pos = try w.skip(9);

        try w.enumValue(proto.Version.tls_1_2);
        try w.slice(&h.server_random);
        {
            try w.int(u8, h.legacy_session_id.len);
            if (h.legacy_session_id.len > 0) try w.slice(h.legacy_session_id);
        }
        try w.enumValue(h.cipher_suite);
        try w.slice(&[_]u8{0}); // compression method

        const ext_len_pos = try w.skip(2); // extensions length placeholder writer
        { // supported versions extension
            try w.enumValue(proto.Extension.supported_versions);
            try w.int(u16, 2);
            try w.enumValue(proto.Version.tls_1_3);
        }
        { // key share extension
            const key_len: u16 = @intCast(h.server_pub_key.len);
            try w.enumValue(proto.Extension.key_share);
            try w.int(u16, key_len + 4);
            try w.enumValue(h.named_group);
            try w.int(u16, key_len);
            try w.slice(h.server_pub_key);
        }
        var ew = w.writerAt(ext_len_pos);
        try ew.int(u16, w.pos() - ext_len_pos - 2);
        var hw = w.writerAt(header_pos);
        try hw.recordHeader(.handshake, w.pos() - 5);
        try hw.handshakeRecordHeader(.server_hello, w.pos() - 9);

        return w.buffered();
    }

    fn makeCertificateRequest(w: *record.Writer) !void {
        const header_pos = try w.skip(4 + 1 + 2);
        const ext_head = w.pos();
        try w.extension(.signature_algorithms, common.supported_signature_algorithms);
        const ext_len = w.pos() - ext_head;
        var hw = w.writerAt(header_pos);
        try hw.handshakeRecordHeader(.certificate_request, ext_len + 3);
        try hw.int(u8, 0); // certificate request context length = 0
        try hw.int(u16, ext_len); // extensions length
    }

    // handshake type (1 byte) and message length (3 bytes)
    const handshake_header_len = 4;

    /// Reads client hello handshake message. Message can be fragmented into
    /// multiple handshake records (RFC 8446 section 5.1). Fragments are joined
    /// in `buf`; unfragmented message is decoded in place from the input.
    /// Nothing but the input reader is changed until the whole message is read.
    fn readClientHelloMessage(input: *Io.Reader, buf: *[max_cleartext_len]u8) !record.Decoder {
        var d = try Record.decoder(input);
        if (d.payload.len > max_cleartext_len) return error.TlsRecordOverflow;
        try d.expectContentType(.handshake);
        if (d.payload.len == 0) return error.TlsUnexpectedMessage;

        var len = d.payload.len;
        if (len >= handshake_header_len and
            len >= handshake_header_len + @as(usize, mem.readInt(u24, d.payload[1..4], .big)))
            return d; // message is in a single record

        // Copy each fragment before reading the next record; the reader may
        // reuse the memory of the record we got from it.
        @memcpy(buf[0..len], d.payload);
        while (true) {
            if (len >= handshake_header_len) {
                const message_len = handshake_header_len + @as(usize, mem.readInt(u24, buf[1..4], .big));
                if (message_len > max_cleartext_len) return error.TlsRecordOverflow;
                if (len >= message_len) break;
            }
            var next = try Record.decoder(input);
            try next.expectContentType(.handshake);
            if (next.payload.len == 0) return error.TlsUnexpectedMessage;
            if (len + next.payload.len > max_cleartext_len) return error.TlsRecordOverflow;
            @memcpy(buf[len..][0..next.payload.len], next.payload);
            len += next.payload.len;
        }
        return .init(.handshake, buf[0..len]);
    }

    fn readClientHello(h: *Self, supported_cipher_suites: []const CipherSuite, server_alpn_protocols: []const []const u8) !void {
        var hello_buf: [max_cleartext_len]u8 = undefined;
        var d = try readClientHelloMessage(h.input, &hello_buf);
        h.transcript.update(d.payload);

        const handshake_type = try d.decode(proto.Handshake);
        if (handshake_type != .client_hello) return error.TlsUnexpectedMessage;
        _ = try d.decode(u24); // handshake length
        if (try d.decode(proto.Version) != .tls_1_2) return error.TlsProtocolVersion;

        h.client_random = try d.array(32);
        { // legacy session id
            const len = try d.decode(u8);
            h.legacy_session_id = try common.dupe(&h.legacy_session_id_buf, try d.slice(len));
        }
        { // cipher suites
            const end_idx = try d.decode(u16) + d.idx;

            while (d.idx < end_idx) {
                const cipher_suite = try d.decode(CipherSuite);
                if (cipher_suites.includes(supported_cipher_suites, cipher_suite) and
                    @backingInt(h.cipher_suite) == 0)
                {
                    h.cipher_suite = cipher_suite;
                }
            }
            if (@backingInt(h.cipher_suite) == 0)
                return error.TlsNoSupportedCiphers;
        }
        try d.skip(2); // compression methods

        var key_share_received = false;
        // extensions
        const extensions_end_idx = try d.decode(u16) + d.idx;
        while (d.idx < extensions_end_idx) {
            const extension_type = try d.decode(proto.Extension);
            const extension_len = try d.decode(u16);

            switch (extension_type) {
                .supported_versions => {
                    var tls_1_3_supported = false;
                    const end_idx = try d.decode(u8) + d.idx;
                    while (d.idx < end_idx) {
                        if (try d.decode(proto.Version) == proto.Version.tls_1_3) {
                            tls_1_3_supported = true;
                        }
                    }
                    if (!tls_1_3_supported) return error.TlsProtocolVersion;
                },
                .key_share => {
                    if (extension_len == 0) return error.TlsDecodeError;
                    key_share_received = true;
                    var selected_named_group_idx = supported_named_groups.len;
                    const end_idx = try d.decode(u16) + d.idx;
                    while (d.idx < end_idx) {
                        const named_group = try d.decode(proto.NamedGroup);
                        switch (@backingInt(named_group)) {
                            0x0001...0x0016,
                            0x001a...0x001c,
                            0xff01...0xff02,
                            => return error.TlsIllegalParameter,
                            else => {},
                        }
                        const client_pub_key = try d.slice(try d.decode(u16));
                        for (supported_named_groups, 0..) |supported, idx| {
                            if (named_group == supported and idx < selected_named_group_idx) {
                                h.named_group = named_group;
                                h.client_pub_key = try common.dupe(&h.client_pub_key_buf, client_pub_key);
                                selected_named_group_idx = idx;
                            }
                        }
                    }
                    if (@backingInt(h.named_group) == 0)
                        return error.TlsIllegalParameter;
                },
                .supported_groups => {
                    const end_idx = try d.decode(u16) + d.idx;
                    while (d.idx < end_idx) {
                        const named_group = try d.decode(proto.NamedGroup);
                        switch (@backingInt(named_group)) {
                            0x0001...0x0016,
                            0x001a...0x001c,
                            0xff01...0xff02,
                            => return error.TlsIllegalParameter,
                            else => {},
                        }
                    }
                },
                .signature_algorithms => {
                    if (@backingInt(h.signature_scheme) == 0) {
                        try d.skip(extension_len);
                    } else {
                        var found = false;
                        const list_len = try d.decode(u16);
                        if (list_len == 0) return error.TlsDecodeError;
                        const end_idx = list_len + d.idx;
                        while (d.idx < end_idx) {
                            const signature_scheme = try d.decode(proto.SignatureScheme);
                            if (signature_scheme == h.signature_scheme) found = true;
                        }
                        if (!found) return error.TlsHandshakeFailure;
                    }
                },
                .application_layer_protocol_negotiation => {
                    // RFC 7301: parse client ALPN extension and select a protocol
                    if (server_alpn_protocols.len > 0) {
                        const list_end = try d.decode(u16) + d.idx;
                        // Find the first server protocol that the client supports
                        // (server preference order)
                        var best_match: ?[]const u8 = null;
                        var best_server_idx: usize = server_alpn_protocols.len;
                        const saved_idx = d.idx;
                        for (server_alpn_protocols, 0..) |server_proto, si| {
                            d.idx = saved_idx;
                            while (d.idx < list_end) {
                                const proto_len = try d.decode(u8);
                                const client_proto = try d.slice(proto_len);
                                if (si < best_server_idx and mem.eql(u8, client_proto, server_proto)) {
                                    best_match = server_proto;
                                    best_server_idx = si;
                                }
                            }
                        }
                        d.idx = list_end;
                        h.alpn_protocol = best_match;
                        if (best_match == null) {
                            return error.TlsNoApplicationProtocol;
                        }
                    } else {
                        try d.skip(extension_len);
                    }
                },
                else => {
                    try d.skip(extension_len);
                },
            }
        }
        if (!key_share_received) return error.TlsMissingExtension;
        if (@backingInt(h.named_group) == 0) return error.TlsIllegalParameter;
    }
};

const testing = std.testing;
const data13 = @import("testdata/tls13.zig");
const testu = @import("testu.zig");

test "read client hello" {
    var reader: Io.Reader = .fixed(&data13.client_hello);
    var h: Handshake = .{
        .input = &reader,
        .output = undefined,
    };
    h.signature_scheme = .ecdsa_secp521r1_sha512; // this must be supported in signature_algorithms extension
    try h.readClientHello(cipher_suites.tls13, &.{});

    try testing.expectEqual(CipherSuite.AES_256_GCM_SHA384, h.cipher_suite);
    try testing.expectEqual(.x25519, h.named_group);
    try testing.expectEqualSlices(u8, &data13.client_random, &h.client_random);
    try testing.expectEqualSlices(u8, &data13.client_public_key, h.client_pub_key);
}

fn expectClientHello(h: *const Handshake) !void {
    try testing.expectEqual(CipherSuite.AES_256_GCM_SHA384, h.cipher_suite);
    try testing.expectEqual(.x25519, h.named_group);
    try testing.expectEqualSlices(u8, &data13.client_random, &h.client_random);
    try testing.expectEqualSlices(u8, &data13.client_public_key, h.client_pub_key);
}

test "read fragmented client hello" {
    var buf: [6 * data13.client_hello.len]u8 = undefined;
    // 1, 2 and 3 split the handshake header, 4 ends right after it
    for ([_]usize{ 1, 2, 3, 4, 5, 64, 100, 247 }) |fragment_len| {
        const records = testu.fragmentHandshakeRecord(&buf, &data13.client_hello, fragment_len);
        try testing.expect(records.len > data13.client_hello.len); // more than one record

        var reader: Io.Reader = .fixed(records);
        var h: Handshake = .{
            .input = &reader,
            .output = undefined,
        };
        h.signature_scheme = .ecdsa_secp521r1_sha512;
        try h.readClientHello(cipher_suites.tls13, &.{});
        try expectClientHello(&h);
        try testing.expectEqual(records.len, reader.seek);
    }
}

/// Yields `data` through a reader with a small buffer, so each new record
/// overwrites the memory of the previous one.
const StreamReader = struct {
    interface: Io.Reader,
    data: []const u8,

    fn init(buffer: []u8, data: []const u8) StreamReader {
        return .{
            .interface = .{
                .vtable = &.{ .stream = stream },
                .buffer = buffer,
                .seek = 0,
                .end = 0,
            },
            .data = data,
        };
    }

    fn stream(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const self: *StreamReader = @fieldParentPtr("interface", r);
        if (self.data.len == 0) return error.EndOfStream;
        const dest = limit.slice(try w.writableSliceGreedy(1));
        const n = @min(dest.len, self.data.len);
        @memcpy(dest[0..n], self.data[0..n]);
        w.advance(n);
        self.data = self.data[n..];
        return n;
    }
};

test "read fragmented client hello from a reader that reuses its buffer" {
    var buf: [6 * data13.client_hello.len]u8 = undefined;
    var reader_buf: [record.header_len + 100]u8 = undefined;
    for ([_]usize{ 1, 3, 4, 100 }) |fragment_len| {
        const records = testu.fragmentHandshakeRecord(&buf, &data13.client_hello, fragment_len);
        var stream = StreamReader.init(reader_buf[0 .. record.header_len + fragment_len], records);
        var h: Handshake = .{
            .input = &stream.interface,
            .output = undefined,
        };
        h.signature_scheme = .ecdsa_secp521r1_sha512;
        try h.readClientHello(cipher_suites.tls13, &.{});
        try expectClientHello(&h);
    }
}

test "read fragmented client hello errors" {
    var buf: [6 * data13.client_hello.len]u8 = undefined;
    const first_record_len = record.header_len + 10;
    const records = testu.fragmentHandshakeRecord(&buf, &data13.client_hello, 10);

    { // continuation is not a handshake record
        var bad: [2 * first_record_len]u8 = undefined;
        @memcpy(&bad, records[0..bad.len]);
        bad[first_record_len] = @backingInt(proto.ContentType.application_data);
        var reader: Io.Reader = .fixed(&bad);
        var h: Handshake = .{ .input = &reader, .output = undefined };
        try testing.expectError(error.TlsUnexpectedMessage, h.readClientHello(cipher_suites.tls13, &.{}));
    }
    { // empty continuation
        const bad = records[0..first_record_len].* ++ record.header(.handshake, 0);
        var reader: Io.Reader = .fixed(&bad);
        var h: Handshake = .{ .input = &reader, .output = undefined };
        try testing.expectError(error.TlsUnexpectedMessage, h.readClientHello(cipher_suites.tls13, &.{}));
    }
    { // message longer than the largest cleartext record
        const bad = record.header(.handshake, 4) ++ [_]u8{ @backingInt(proto.Handshake.client_hello), 0xff, 0xff, 0xff };
        var reader: Io.Reader = .fixed(&bad);
        var h: Handshake = .{ .input = &reader, .output = undefined };
        try testing.expectError(error.TlsRecordOverflow, h.readClientHello(cipher_suites.tls13, &.{}));
    }
    { // input ends before the whole message is read
        var reader: Io.Reader = .fixed(records[0..first_record_len]);
        var h: Handshake = .{ .input = &reader, .output = undefined };
        try testing.expectError(error.EndOfStream, h.readClientHello(cipher_suites.tls13, &.{}));
    }
}

test "make server hello" {
    var h: Handshake = .{ .input = undefined, .output = undefined };

    h.cipher_suite = .AES_256_GCM_SHA384;
    testu.fillFrom(&h.server_random, 0);
    testu.fillFrom(&h.server_pub_key_buf, 0x20);
    h.named_group = .x25519;
    h.server_pub_key = h.server_pub_key_buf[0..32];

    const expected = &testu.hexToBytes(
        \\ 16 03 03 00 5a 02 00 00 56
        \\ 03 03
        \\ 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f
        \\ 00
        \\ 13 02 00
        \\ 00 2e 00 2b 00 02 03 04
        \\ 00 33 00 24 00 1d 00 20
        \\ 20 21 22 23 24 25 26 27 28 29 2a 2b 2c 2d 2e 2f 30 31 32 33 34 35 36 37 38 39 3a 3b 3c 3d 3e 3f
    );

    var buffer: [128]u8 = undefined;
    var w: record.Writer = .init(&buffer);
    const actual = try h.makeServerHello(&w);
    try testing.expectEqual(95, actual.len);
    try testing.expectEqualSlices(u8, expected, actual);
}

test "make certificate request" {
    var buffer: [32]u8 = undefined;

    const expected = testu.hexToBytes("0d 00 00 1b" ++ // handshake header
        "00 00 18" ++ // extension length
        "00 0d" ++ // signature algorithms extension
        "00 14" ++ // extension length
        "00 12" ++ // list length 6 * 2 bytes
        "04 03 05 03 08 04 08 05 08 06 08 07 02 01 04 01 05 01" // signature schemes
    );

    var w: record.Writer = .init(&buffer);
    try Handshake.makeCertificateRequest(&w);
    try testing.expectEqualSlices(u8, &expected, w.buffered());
}

pub const NonBlock = struct {
    const Self = @This();

    // inner sync handshake
    inner: Handshake = undefined,
    opt: Options = undefined,
    state: State = undefined,

    const State = enum {
        init,
        client_flight_1,
        server_flight,
        client_flight_2,

        fn next(self: *State) void {
            self.* = @fromBackingInt(@intCast(@backingInt(self.*) + 1));
        }
    };

    pub fn init(opt: Options) Self {
        var inner: Handshake = .{
            .input = undefined,
            .output = undefined,
        };
        inner.initKeys(opt);
        return .{
            .opt = opt,
            .inner = inner,
            .state = .init,
        };
    }

    fn recv(self: *Self) !void {
        const prev: Transcript = self.inner.transcript;
        errdefer self.inner.transcript = prev;

        switch (self.state) {
            .init => {
                try self.inner.clientFlight1(self.opt);
                self.state.next();
            },
            .server_flight => {
                try self.inner.clientFlight2(self.opt);
                self.state.next();
            },
            else => return,
        }
    }

    /// True when handshake is successfully finished
    pub fn done(self: Self) bool {
        return self.state == .client_flight_2;
    }

    /// Runs next handshake step.
    pub fn run(
        self: *Self,
        /// Data received from the peer
        recv_buf: []const u8,
        /// Scratch buffer where data to be sent to the peer will be prepared
        send_buf: []u8,
    ) !struct {
        /// Number of bytes consumed from recv_buf
        recv_pos: usize,
        /// Number of bytes prepared in send_buf
        send_pos: usize,
        /// Unused part of the recv_buf,
        unused_recv: []const u8,
        /// Part of the send_buf that should be sent to the peer
        send: []const u8,
    } {
        if (self.done()) return .{
            .recv_pos = 0,
            .send_pos = 0,
            .unused_recv = &.{},
            .send = &.{},
        };

        var reader: Io.Reader = .fixed(recv_buf);
        self.inner.input = &reader;
        var writer: Io.Writer = .fixed(send_buf);
        self.inner.output = &writer;

        var recv_pos: usize = 0;
        out: switch (self.state) {
            .init, .server_flight => {
                self.recv() catch |err| switch (err) {
                    error.EndOfStream, error.InputBufferUndersize => {
                        return .{
                            .recv_pos = 0,
                            .send_pos = 0,
                            .unused_recv = recv_buf,
                            .send = &.{},
                        };
                    },
                    else => return err,
                };
                recv_pos = reader.seek;
                continue :out self.state;
            },
            .client_flight_1 => {
                if (recv_buf.ptr == send_buf.ptr and recv_pos != recv_buf.len) {
                    // recv buffer is fully consumed, same buffer can be used for write
                    return error.TlsUnexpectedMessage;
                }
                try self.inner.serverFlight(self.opt);
                self.state.next();
            },
            .client_flight_2 => {
                // done
            },
        }

        return .{
            .recv_pos = recv_pos,
            .send_pos = writer.end,
            .unused_recv = recv_buf[recv_pos..],
            .send = writer.buffered(),
        };
    }

    /// Cipher produced in handshake, null until successful handshake.
    pub fn cipher(self: Self) ?Cipher {
        return if (self.done()) self.inner.cipher else null;
    }

    /// ALPN protocol negotiated during handshake, null if none.
    pub fn alpnProtocol(self: Self) ?[]const u8 {
        return self.inner.alpn_protocol;
    }
};
