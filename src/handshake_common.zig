const std = @import("std");
const assert = std.debug.assert;
const mem = std.mem;
const crypto = std.crypto;
const Certificate = crypto.Certificate;
const der = Certificate.der;
const Io = std.Io;

const Transcript = @import("transcript.zig").Transcript;
const PrivateKey = @import("PrivateKey.zig");
const record = @import("record.zig");
const rsa = @import("rsa/rsa.zig");
const proto = @import("protocol.zig");

const X25519 = crypto.dh.X25519;
const EcdsaP256Sha256 = crypto.sign.ecdsa.EcdsaP256Sha256;
const EcdsaP384Sha384 = crypto.sign.ecdsa.EcdsaP384Sha384;
const MLKem768 = crypto.kem.ml_kem.MLKem768;

pub const supported_signature_algorithms = &[_]proto.SignatureScheme{
    .ecdsa_secp256r1_sha256,
    .ecdsa_secp384r1_sha384,
    .rsa_pss_rsae_sha256,
    .rsa_pss_rsae_sha384,
    .rsa_pss_rsae_sha512,
    .ed25519,
    .rsa_pkcs1_sha1,
    .rsa_pkcs1_sha256,
    .rsa_pkcs1_sha384,
};

pub const CertKeyPair = struct {
    /// A chain of one or more certificates, leaf first.
    ///
    /// Each X.509 certificate contains the public key of a key pair, extra
    /// information (the name of the holder, the name of an issuer of the
    /// certificate, validity time spans) and a signature generated using the
    /// private key of the issuer of the certificate.
    ///
    /// All certificates from the bundle are sent to the other side when creating
    /// Certificate tls message.
    ///
    /// Leaf certificate and private key are used to create signature for
    /// CertifyVerify tls message.
    bundle: Certificate.Bundle,

    /// Private key corresponding to the public key in leaf certificate from the
    /// bundle.
    key: PrivateKey,

    /// Ecdsa key pair derived from key. Computed on init and cached because it
    /// is costly operation. Important for server which is creating many
    /// signatures with the same key to not repeat that operation.
    ecdsa_key_pair: ?EcdsaKeyPair = null,

    pub fn fromFilePath(
        allocator: mem.Allocator,
        io: Io,
        dir: std.Io.Dir,
        cert_path: []const u8,
        key_path: []const u8,
    ) !CertKeyPair {
        const bundle = try cert.fromFilePath(allocator, io, dir, cert_path);
        const key_file = try dir.openFile(io, key_path, .{});
        defer key_file.close(io);

        const key = try PrivateKey.fromFile(allocator, io, key_file);

        return .{ .bundle = bundle, .key = key, .ecdsa_key_pair = try EcdsaKeyPair.init(key) };
    }

    pub fn fromFilePathAbsolute(
        allocator: mem.Allocator,
        io: Io,
        cert_path: []const u8,
        key_path: []const u8,
    ) !CertKeyPair {
        const bundle = try cert.fromFilePathAbsolute(allocator, io, cert_path);
        const key_file = try std.Io.Dir.openFileAbsolute(io, key_path, .{});
        defer key_file.close(io);

        const key = try PrivateKey.fromFile(allocator, io, key_file);

        return .{ .bundle = bundle, .key = key, .ecdsa_key_pair = try EcdsaKeyPair.init(key) };
    }

    pub fn fromSlice(
        allocator: mem.Allocator,
        io: Io,
        cert_slice: []const u8,
        key_slice: []const u8,
    ) !CertKeyPair {
        const key = try PrivateKey.parsePem(key_slice);
        const bundle = try cert.fromSlice(allocator, io, cert_slice);

        return .{ .bundle = bundle, .key = key, .ecdsa_key_pair = try EcdsaKeyPair.init(key) };
    }

    pub fn deinit(c: *CertKeyPair, allocator: mem.Allocator) void {
        c.bundle.deinit(allocator);
    }

    const EcdsaKeyPair = union(enum) {
        ecdsa_secp256r1_sha256: EcdsaP256Sha256.KeyPair,
        ecdsa_secp384r1_sha384: EcdsaP384Sha384.KeyPair,

        fn init(pk: PrivateKey) !?EcdsaKeyPair {
            switch (pk.signature_scheme) {
                inline .ecdsa_secp256r1_sha256,
                .ecdsa_secp384r1_sha384,
                => |comptime_scheme| {
                    const Ecdsa = SchemeEcdsa(comptime_scheme);
                    const key = pk.key.ecdsa;
                    const key_len = Ecdsa.SecretKey.encoded_length;
                    if (key.len < key_len) return error.InvalidEncoding;
                    const secret_key = try Ecdsa.SecretKey.fromBytes(key[0..key_len].*);
                    const key_pair = try Ecdsa.KeyPair.fromSecretKey(secret_key);
                    return switch (comptime_scheme) {
                        .ecdsa_secp256r1_sha256 => .{ .ecdsa_secp256r1_sha256 = key_pair },
                        .ecdsa_secp384r1_sha384 => .{ .ecdsa_secp384r1_sha384 = key_pair },
                        else => unreachable,
                    };
                },
                else => return null,
            }
        }
    };
};

pub const cert = struct {
    // A chain of one or more certificates.
    //
    // They are used to verify that certificate chain sent by the other side
    // forms valid trust chain.
    pub const Bundle = crypto.Certificate.Bundle;

    pub fn fromFilePath(allocator: mem.Allocator, io: Io, dir: std.Io.Dir, path: []const u8) !Bundle {
        var bundle: Bundle = .empty;
        try bundle.addCertsFromFilePath(allocator, io, Io.Clock.real.now(io), dir, path);
        return bundle;
    }

    pub fn fromFilePathAbsolute(allocator: mem.Allocator, io: Io, path: []const u8) !Bundle {
        var bundle: Bundle = .empty;
        try bundle.addCertsFromFilePathAbsolute(allocator, io, Io.Clock.real.now(io), path);
        return bundle;
    }

    pub fn fromSystem(allocator: mem.Allocator, io: Io) !Bundle {
        var bundle: Bundle = .empty;
        try bundle.rescan(allocator, io, Io.Clock.real.now(io));
        return bundle;
    }

    pub fn fromSlice(allocator: mem.Allocator, io: Io, slice: []const u8) !Bundle {
        const base64 = std.base64.standard.decoderWithIgnore(" \t\r\n");
        const size = slice.len;
        const ts = Io.Clock.real.now(io);

        var bundle: Bundle = .empty;

        //Contains modified code from std.crypto.Certificate.Bundle.addCertsFromFile
        const decoded_size_upper_bound = size / 4 * 3;
        const needed_capacity = std.math.cast(u32, decoded_size_upper_bound + size) orelse
            return Certificate.Bundle.AddCertsFromFileError.CertificateAuthorityBundleTooBig;
        try bundle.bytes.ensureUnusedCapacity(allocator, needed_capacity);
        const end_reserved: u32 = @intCast(bundle.bytes.items.len + decoded_size_upper_bound);
        const buffer = bundle.bytes.allocatedSlice()[end_reserved..];
        @memcpy(buffer[0..size], slice);
        const encoded_bytes = buffer[0..size];

        const begin_marker = "-----BEGIN CERTIFICATE-----";
        const end_marker = "-----END CERTIFICATE-----";

        var start_index: usize = 0;
        while (mem.indexOfPos(u8, encoded_bytes, start_index, begin_marker)) |begin_marker_start| {
            const cert_start = begin_marker_start + begin_marker.len;
            const cert_end = mem.indexOfPos(u8, encoded_bytes, cert_start, end_marker) orelse
                return Certificate.Bundle.AddCertsFromFileError.MissingEndCertificateMarker;
            start_index = cert_end + end_marker.len;
            const encoded_cert = mem.trim(u8, encoded_bytes[cert_start..cert_end], " \t\r\n");
            const decoded_start: u32 = @intCast(bundle.bytes.items.len);
            const dest_buf = bundle.bytes.allocatedSlice()[decoded_start..];
            bundle.bytes.items.len += try base64.decode(dest_buf, encoded_cert);
            try bundle.parseCert(allocator, decoded_start, ts.toSeconds());
        }
        return bundle;
    }
};

pub const CertificateBuilder = struct {
    cert_key_pair: *CertKeyPair,
    transcript: *Transcript,
    tls_version: proto.Version = .tls_1_3,
    side: proto.Side = .client,
    rng: std.Random,

    pub fn makeCertificate(h: CertificateBuilder, w: *record.Writer) !void {
        const certs = h.cert_key_pair.bundle.bytes.items;
        const certs_count = h.cert_key_pair.bundle.map.size;

        // Differences between tls 1.3 and 1.2
        // TLS 1.3 has request context in header and extensions for each certificate.
        // Here we use empty length for each field.
        // TLS 1.2 don't have these two fields.
        const request_context, const extensions = if (h.tls_version == .tls_1_3)
            .{ &[_]u8{0}, &[_]u8{ 0, 0 } }
        else
            .{ &[_]u8{}, &[_]u8{} };
        const certs_len = certs.len + (3 + extensions.len) * certs_count;

        // Write handshake header
        try w.handshakeRecordHeader(.certificate, certs_len + request_context.len + 3);
        try w.slice(request_context);
        try w.int(u24, certs_len);

        // Write each certificate
        var index: u32 = 0;
        while (index < certs.len) {
            const e = try der.Element.parse(certs, index);
            const crt = certs[index..e.slice.end];
            try w.int(u24, crt.len); // certificate length
            try w.slice(crt); // certificate
            try w.slice(extensions); // certificate extensions
            index = e.slice.end;
        }
    }

    pub fn makeCertificateVerify(h: CertificateBuilder, w: *record.Writer) !void {
        // Creates signature for client certificate signature message.
        // Returns signature bytes and signature scheme.
        //
        // Every branch below returns a slice pointing into this buffer, so it
        // has to outlive the switch. 512 bytes is the largest of the three: an
        // RSA-4096 signature. ECDSA DER and Ed25519 are much smaller.
        var buf: [512]u8 = undefined;
        const signature, const signature_scheme = switch (h.cert_key_pair.key.signature_scheme) {
            inline .ecdsa_secp256r1_sha256,
            .ecdsa_secp384r1_sha384,
            => |comptime_scheme| brk: {
                const Ecdsa = SchemeEcdsa(comptime_scheme);
                const key_pair = switch (comptime_scheme) {
                    .ecdsa_secp256r1_sha256 => h.cert_key_pair.ecdsa_key_pair.?.ecdsa_secp256r1_sha256,
                    .ecdsa_secp384r1_sha384 => h.cert_key_pair.ecdsa_key_pair.?.ecdsa_secp384r1_sha384,
                    else => unreachable,
                };
                var signer = try key_pair.signer(null);
                h.setSignatureVerifyBytes(&signer);
                const signature = try signer.finalize();
                break :brk .{
                    signature.toDer(buf[0..Ecdsa.Signature.der_encoded_length_max]),
                    comptime_scheme,
                };
            },
            inline .rsa_pss_rsae_sha256,
            .rsa_pss_rsae_sha384,
            .rsa_pss_rsae_sha512,
            => |comptime_scheme| brk: {
                const Hash = SchemeHash(comptime_scheme);
                var signer = try h.cert_key_pair.key.key.rsa.signerOaep(Hash, null);
                h.setSignatureVerifyBytes(&signer);
                const signature = try signer.finalize(&buf, h.rng);
                break :brk .{ signature.bytes, comptime_scheme };
            },
            .ed25519 => brk: {
                // EdDSA signs the whole message in one shot (no incremental
                // hash state), so unlike the branches above this bypasses
                // setSignatureVerifyBytes and builds the TLS 1.3 CertificateVerify
                // content directly. Ed25519 isn't defined for TLS 1.2's
                // CertificateVerify construction, so tls_1_2 isn't handled here.
                const Eddsa = crypto.sign.Ed25519;
                const message = if (h.side == .server)
                    h.transcript.serverCertificateVerify()
                else
                    h.transcript.clientCertificateVerify();
                const signature = try h.cert_key_pair.key.key.ed25519.sign(message, null);
                buf[0..Eddsa.Signature.encoded_length].* = signature.toBytes();
                break :brk .{ buf[0..Eddsa.Signature.encoded_length], .ed25519 };
            },
            else => return error.TlsUnknownSignatureScheme,
        };

        try w.handshakeRecordHeader(.certificate_verify, signature.len + 4);
        try w.enumValue(signature_scheme);
        try w.int(u16, signature.len);
        try w.slice(signature);
    }

    fn setSignatureVerifyBytes(h: CertificateBuilder, signer: anytype) void {
        if (h.tls_version == .tls_1_2) {
            // tls 1.2 signature uses current transcript hash value.
            // ref: https://datatracker.ietf.org/doc/html/rfc5246.html#section-7.4.8
            const Hash = @TypeOf(signer.h);
            signer.h = h.transcript.hash(Hash);
        } else {
            // tls 1.3 signature is computed over concatenation of 64 spaces,
            // context, separator and content.
            // ref: https://datatracker.ietf.org/doc/html/rfc8446#section-4.4.3
            if (h.side == .server) {
                signer.update(h.transcript.serverCertificateVerify());
            } else {
                signer.update(h.transcript.clientCertificateVerify());
            }
        }
    }
};

fn SchemeEcdsa(comptime scheme: proto.SignatureScheme) type {
    return switch (scheme) {
        .ecdsa_secp256r1_sha256 => EcdsaP256Sha256,
        .ecdsa_secp384r1_sha384 => EcdsaP384Sha384,
        else => unreachable,
    };
}

pub const CertificateParser = struct {
    pub_key_algo: Certificate.Parsed.PubKeyAlgo = undefined,
    pub_key_buf: [1038]u8 = undefined,
    pub_key: []const u8 = undefined,

    signature_scheme: proto.SignatureScheme = @fromBackingInt(@intCast(0)),
    signature_buf: [1024]u8 = undefined,
    signature: []const u8 = undefined,

    root_ca: Certificate.Bundle,
    host: []const u8,
    skip_verify: bool = false,
    now_sec: i64,

    pub fn parseCertificate(h: *CertificateParser, d: *record.Decoder, tls_version: proto.Version) !void {
        if (tls_version == .tls_1_3) {
            const request_context = try d.decode(u8);
            if (request_context != 0) return error.TlsIllegalParameter;
        }

        // All certificates must fit into single record (in current implementation),
        // so 128 should be enough space for certificates from one tls record.
        var certificates_buf: [128][]const u8 = undefined;
        const certs_len = try d.decode(u24);
        var certs_count: usize = 0;
        const start_idx = d.idx;
        while (d.idx - start_idx < certs_len) {
            const crt_len = try d.decode(u24);
            const crt = try d.slice(crt_len);
            if (tls_version == .tls_1_3) {
                // certificate extensions present in tls 1.3
                try d.skip(try d.decode(u16));
            }
            if (certs_count >= certificates_buf.len) return error.TlsDecodeError;
            certificates_buf[certs_count] = crt;
            certs_count += 1;
        }
        if (certs_count == 0) {
            if (h.skip_verify) return;
            return error.CertificateIssuerNotFound;
        }

        const certificates = certificates_buf[0..certs_count];
        const target = try (Certificate{ .buffer = certificates[0], .index = 0 }).parse();

        if (!h.skip_verify and h.host.len > 0) {
            if (target.subjectAltName().len == 0) return error.CertificateHostMismatch; // TODO: mybe just with flag
            try target.verifyHostName(h.host);
        }
        h.pub_key = try dupe(&h.pub_key_buf, target.pubKey());
        h.pub_key_algo = target.pub_key_algo;

        if (!h.skip_verify) {
            var flags_buf: [certificates_buf.len]PathFinder.Flags = @splat(.{});
            var finder = PathFinder{
                .certificates = certificates,
                .target = target,
                .flags = flags_buf[0..certificates.len],
                .now_sec = h.now_sec,
                .root_ca = h.root_ca,
            };
            if (!try finder.run())
                return error.CertificateIssuerNotFound;
        }
    }

    // Find path through certificates from target to the anchor (trusted by some root ca).
    // Ref: https://medium.com/@sleevi_/path-building-vs-path-verifying-the-chain-of-pain-9fbab861d7d6
    //      https://github.com/Netflix/bettertls
    const PathFinder = struct {
        const Flags = packed struct {
            // in the currently exploring path
            in_path: bool = false,
            // don't test if this an anchor any more
            not_anchor: bool = false,
            // failed to parse this certificate
            // or it has incompatabile extensions
            // skip it
            invalid: bool = false,
            _: u5 = 0,
        };

        certificates: [][]const u8,
        target: Certificate.Parsed,
        flags: []Flags,
        root_ca: Certificate.Bundle,
        now_sec: i64,

        fn run(self: *PathFinder) !bool {
            return self.find(self.target, 0);
        }

        fn find(self: *PathFinder, current: Certificate.Parsed, current_idx: usize) !bool {
            var flag = &self.flags[current_idx];
            flag.in_path = true;
            if (!flag.not_anchor) {
                if (self.root_ca.verify(current, self.now_sec)) |_| {
                    return true; // we reached anchor, path completed
                } else |_| {
                    flag.not_anchor = true;
                }
            }

            for (self.certificates[1..], 1..) |buf, idx| {
                flag = &self.flags[idx];
                if (flag.in_path or flag.invalid) continue;

                const intermediate = (Certificate{ .buffer = buf, .index = 0 }).parse() catch {
                    flag.invalid = true;
                    continue;
                };
                if (!try verifyNameConstraints(self.target, intermediate) or !try verifyExtensions(intermediate)) {
                    flag.invalid = true;
                    continue;
                }

                if (current.verify(intermediate, self.now_sec)) {
                    if (try self.find(intermediate, idx)) {
                        return true;
                    }
                    flag.in_path = false;
                    continue;
                } else |_| continue;
            }
            return false;
        }

        fn verifyNameConstraints(target: Certificate.Parsed, intermediate: Certificate.Parsed) !bool {
            const GeneralNameTag = enum(u5) {
                otherName = 0,
                rfc822Name = 1,
                dNSName = 2,
                x400Address = 3,
                directoryName = 4,
                ediPartyName = 5,
                uniformResourceIdentifier = 6,
                iPAddress = 7,
                registeredID = 8,
                _,
            };

            const SanIterator = struct {
                const Self = @This();
                buffer: []const u8,
                index: u32 = 0,
                tag: ?GeneralNameTag,

                fn init(subject_alt_name: []const u8, tag: ?GeneralNameTag) Self {
                    return .{
                        .buffer = subject_alt_name,
                        .tag = tag,
                        .index = 0,
                    };
                }

                const Result = struct {
                    tag: GeneralNameTag,
                    value: []const u8,

                    fn match(tgt: Result, oth: Result) bool {
                        assert(tgt.tag == oth.tag);
                        return switch (tgt.tag) {
                            .dNSName => (tgt.value.len >= oth.value.len) and
                                mem.eql(u8, oth.value, tgt.value[tgt.value.len - oth.value.len ..]),
                            .iPAddress => {
                                // TODO ip v6
                                const ip1 = tgt.value;
                                const ip2 = oth.value;
                                if (ip1.len == 4 and ip2.len >= 4) {
                                    const mask = if (ip2.len == 8) ip2[4..] else &[_]u8{ 255, 255, 255, 255 };
                                    for (0..4) |i| {
                                        if (ip1[i] & mask[i] != ip2[i] & mask[i])
                                            return false;
                                    }
                                    return true;
                                }
                                if (ip1.len == 16) {
                                    return mem.eql(u8, ip1, ip2);
                                }
                                return false;
                            },
                            else => unreachable,
                        };
                    }
                };

                fn next(self: *Self) !?Result {
                    while (true) {
                        if (self.index >= self.buffer.len) {
                            return null;
                        }
                        var general_name = try der.Element.parse(self.buffer, self.index);
                        if (general_name.identifier.tag == .sequence) {
                            general_name = try der.Element.parse(self.buffer, general_name.slice.start);
                        }
                        self.index = general_name.slice.end;
                        const tag: GeneralNameTag = @fromBackingInt(@intCast(@backingInt(general_name.identifier.tag)));
                        if (tag == .dNSName or tag == .iPAddress) {
                            if (self.tag == null or self.tag.? == tag) {
                                const value = self.buffer[general_name.slice.start..general_name.slice.end];
                                return .{
                                    .tag = tag,
                                    .value = value,
                                };
                            }
                        }
                    }
                }
            };

            const cert_bytes = intermediate.certificate.buffer[intermediate.certificate.index..];
            const outer_extensions = try der.Element.parse(cert_bytes, intermediate.pub_key_slice.end);
            if (outer_extensions.identifier.tag == .bitstring) {
                const extensions = try der.Element.parse(cert_bytes, outer_extensions.slice.start);
                var ext_i = extensions.slice.start;
                while (ext_i < extensions.slice.end) {
                    const extension = try der.Element.parse(cert_bytes, ext_i);
                    ext_i = extension.slice.end;
                    const oid_elem = try der.Element.parse(cert_bytes, extension.slice.start);

                    const is_name_constrainst_extension = mem.eql(u8, cert_bytes[oid_elem.slice.start..oid_elem.slice.end], &.{ 0x55, 0x1D, 0x1E });
                    if (is_name_constrainst_extension) {
                        const critical_elem = try der.Element.parse(cert_bytes, oid_elem.slice.end);
                        const ext_bytes_elem = if (critical_elem.identifier.tag != .boolean)
                            critical_elem
                        else
                            try der.Element.parse(cert_bytes, critical_elem.slice.end);
                        if (ext_bytes_elem.identifier.tag == .octetstring) {
                            const name_constraints = try der.Element.parse(cert_bytes, ext_bytes_elem.slice.start);
                            if (name_constraints.identifier.tag == .sequence) {
                                var nc_i = name_constraints.slice.start;
                                while (nc_i < name_constraints.slice.end) {
                                    const subtrees = try der.Element.parse(cert_bytes, nc_i);
                                    nc_i = subtrees.slice.end;
                                    const subtrees_buf = cert_bytes[subtrees.slice.start..subtrees.slice.end];
                                    switch (@backingInt(subtrees.identifier)) {
                                        // permitted subtree
                                        0xa0 => {
                                            var tgt_iter: SanIterator = .init(target.subjectAltName(), null);
                                            while (try tgt_iter.next()) |tgt| {
                                                var permitted_count: ?usize = null;
                                                var per_iter: SanIterator = .init(subtrees_buf, tgt.tag);
                                                while (try per_iter.next()) |per| {
                                                    permitted_count = permitted_count orelse 0;
                                                    if (tgt.match(per)) permitted_count = permitted_count.? + 1;
                                                }
                                                // If there is any permitted name constraint for that tag, it must match at least one.
                                                if (permitted_count) |pc|
                                                    if (pc == 0) return false;
                                            }
                                        },
                                        // excluded subtree
                                        0xa1 => {
                                            var tgt_iter: SanIterator = .init(target.subjectAltName(), null);
                                            while (try tgt_iter.next()) |tgt| {
                                                var exc_iter: SanIterator = .init(subtrees_buf, tgt.tag);
                                                while (try exc_iter.next()) |exc| {
                                                    // Should not match any excluded name constraint.
                                                    if (tgt.match(exc))
                                                        return false;
                                                }
                                            }
                                        },
                                        else => {},
                                    }
                                }
                            }
                        }
                    }
                }
            }
            return true;
        }

        fn verifyExtensions(parsed: Certificate.Parsed) !bool {
            const VerifyResult = struct {
                is_ca: bool = false,
                key_usage: packed struct {
                    _r1: u2 = 0,
                    cert_sign: bool = false,
                    _r2: u5 = 0,
                } = .{},
                // null if there is no extended key usage
                ext_key_usage: ?bool = null,

                fn valid(result: @This()) bool {
                    return result.is_ca and
                        result.key_usage.cert_sign and
                        (result.ext_key_usage == null or result.ext_key_usage.?);
                }
            };
            var result: VerifyResult = .{};

            const cert_bytes = parsed.certificate.buffer[parsed.certificate.index..];
            const outer_extensions = try der.Element.parse(cert_bytes, parsed.pub_key_slice.end);
            if (outer_extensions.identifier.tag == .bitstring) {
                const extensions = try der.Element.parse(cert_bytes, outer_extensions.slice.start);
                var ext_i = extensions.slice.start;
                while (ext_i < extensions.slice.end) {
                    const extension = try der.Element.parse(cert_bytes, ext_i);
                    ext_i = extension.slice.end;
                    const oid_elem = try der.Element.parse(cert_bytes, extension.slice.start);

                    const ext_id = Certificate.parseExtensionId(cert_bytes, oid_elem) catch |err| switch (err) {
                        error.CertificateHasUnrecognizedObjectId => continue,
                        else => |e| return e,
                    };
                    const critical_elem = try der.Element.parse(cert_bytes, oid_elem.slice.end);
                    const ext_bytes_elem = if (critical_elem.identifier.tag != .boolean)
                        critical_elem
                    else
                        try der.Element.parse(cert_bytes, critical_elem.slice.end);
                    switch (ext_id) {
                        .basic_constraints => {
                            if (ext_bytes_elem.identifier.tag == .octetstring) {
                                const bc = try der.Element.parse(cert_bytes, ext_bytes_elem.slice.start);
                                if (bc.identifier.tag == .sequence) {
                                    const val = try der.Element.parse(cert_bytes, bc.slice.start);
                                    if (val.identifier.tag == .boolean and val.slice.end - val.slice.start == 1) {
                                        result.is_ca = cert_bytes[val.slice.start..val.slice.end][0] == 0xff;
                                    }
                                }
                            }
                        },
                        .key_usage => {
                            if (ext_bytes_elem.identifier.tag == .octetstring) {
                                const ku = try der.Element.parse(cert_bytes, ext_bytes_elem.slice.start);
                                if (ku.identifier.tag == .bitstring and ku.slice.end - ku.slice.start == 2) {
                                    result.key_usage = @bitCast(cert_bytes[ku.slice.start..][1]);
                                }
                            }
                        },
                        .ext_key_usage => {
                            // If key usage extension is not empty it must include server_auth purpose
                            if (ext_bytes_elem.identifier.tag == .octetstring) {
                                const key_purpose_ids = try der.Element.parse(cert_bytes, ext_bytes_elem.slice.start);
                                if (key_purpose_ids.identifier.tag == .sequence) {
                                    var kp_i = key_purpose_ids.slice.start;
                                    while (kp_i < key_purpose_ids.slice.end) {
                                        const key_purpose_id = try der.Element.parse(cert_bytes, kp_i);
                                        kp_i = key_purpose_id.slice.end;
                                        if (key_purpose_id.identifier.tag == .object_identifier) {
                                            const key_purpose = KeyPurpose.parse(cert_bytes, key_purpose_id);
                                            result.ext_key_usage = result.ext_key_usage orelse false;
                                            if (key_purpose == .server_auth) result.ext_key_usage = true;
                                        }
                                    }
                                }
                            }
                        },
                        else => continue,
                    }
                }
            }

            return result.valid();
        }

        const KeyPurpose = enum {
            server_auth,
            client_auth,
            code_signing,
            email_protection,
            time_stamping,
            ocsp_signing,
            any,
            unknown,

            pub const map = std.StaticStringMap(KeyPurpose).initComptime(.{
                .{ &.{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01 }, .server_auth },
                .{ &.{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02 }, .client_auth },
                .{ &.{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03 }, .code_signing },
                .{ &.{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x04 }, .email_protection },
                .{ &.{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08 }, .time_stamping },
                .{ &.{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09 }, .ocsp_signing },
                .{ &.{ 0x55, 0x1d, 0x25, 0x00 }, .any },
            });

            fn parse(bytes: []const u8, element: der.Element) KeyPurpose {
                assert(element.identifier.tag == .object_identifier);
                const oid_bytes = bytes[element.slice.start..element.slice.end];
                return KeyPurpose.map.get(oid_bytes) orelse return .unknown;
            }
        };
    };

    pub fn parseCertificateVerify(h: *CertificateParser, d: *record.Decoder) !void {
        h.signature_scheme = try d.decode(proto.SignatureScheme);
        h.signature = try dupe(&h.signature_buf, try d.slice(try d.decode(u16)));
    }

    pub fn verifySignature(h: *CertificateParser, verify_bytes: []const u8) !void {
        switch (h.signature_scheme) {
            inline .ecdsa_secp256r1_sha256,
            .ecdsa_secp384r1_sha384,
            => |comptime_scheme| {
                if (h.pub_key_algo != .X9_62_id_ecPublicKey) return error.TlsBadSignatureScheme;
                const cert_named_curve = h.pub_key_algo.X9_62_id_ecPublicKey;
                switch (cert_named_curve) {
                    inline .secp384r1, .X9_62_prime256v1 => |comptime_cert_named_curve| {
                        const Ecdsa = SchemeEcdsaCert(comptime_scheme, comptime_cert_named_curve);
                        const key = try Ecdsa.PublicKey.fromSec1(h.pub_key);
                        const sig = try Ecdsa.Signature.fromDer(h.signature);
                        try sig.verify(verify_bytes, key);
                    },
                    else => return error.TlsUnknownSignatureScheme,
                }
            },
            .ed25519 => {
                if (h.pub_key_algo != .curveEd25519) return error.TlsBadSignatureScheme;
                const Eddsa = crypto.sign.Ed25519;
                if (h.signature.len != Eddsa.Signature.encoded_length) return error.InvalidEncoding;
                const sig = Eddsa.Signature.fromBytes(h.signature[0..Eddsa.Signature.encoded_length].*);
                if (h.pub_key.len != Eddsa.PublicKey.encoded_length) return error.InvalidEncoding;
                const key = try Eddsa.PublicKey.fromBytes(h.pub_key[0..Eddsa.PublicKey.encoded_length].*);
                try sig.verify(verify_bytes, key);
            },
            inline .rsa_pss_rsae_sha256,
            .rsa_pss_rsae_sha384,
            .rsa_pss_rsae_sha512,
            => |comptime_scheme| {
                if (h.pub_key_algo != .rsaEncryption) return error.TlsBadSignatureScheme;
                const Hash = SchemeHash(comptime_scheme);
                const pk = try rsa.PublicKey.fromDer(h.pub_key);
                const sig = rsa.Pss(Hash).Signature{ .bytes = h.signature };
                try sig.verify(verify_bytes, pk, null);
            },
            inline .rsa_pkcs1_sha1,
            .rsa_pkcs1_sha256,
            .rsa_pkcs1_sha384,
            .rsa_pkcs1_sha512,
            => |comptime_scheme| {
                if (h.pub_key_algo != .rsaEncryption) return error.TlsBadSignatureScheme;
                const Hash = SchemeHash(comptime_scheme);
                const pk = try rsa.PublicKey.fromDer(h.pub_key);
                const sig = rsa.PKCS1v1_5(Hash).Signature{ .bytes = h.signature };
                try sig.verify(verify_bytes, pk);
            },
            else => return error.TlsUnknownSignatureScheme,
        }
    }

    fn SchemeEcdsaCert(comptime scheme: proto.SignatureScheme, comptime cert_named_curve: Certificate.NamedCurve) type {
        const Sha256 = crypto.hash.sha2.Sha256;
        const Sha384 = crypto.hash.sha2.Sha384;
        const Ecdsa = crypto.sign.ecdsa.Ecdsa;

        return switch (scheme) {
            .ecdsa_secp256r1_sha256 => Ecdsa(cert_named_curve.Curve(), Sha256),
            .ecdsa_secp384r1_sha384 => Ecdsa(cert_named_curve.Curve(), Sha384),
            else => @compileError("bad scheme"),
        };
    }
};

fn SchemeHash(comptime scheme: proto.SignatureScheme) type {
    const Sha256 = crypto.hash.sha2.Sha256;
    const Sha384 = crypto.hash.sha2.Sha384;
    const Sha512 = crypto.hash.sha2.Sha512;

    return switch (scheme) {
        .rsa_pkcs1_sha1 => crypto.hash.Sha1,
        .rsa_pss_rsae_sha256, .rsa_pkcs1_sha256 => Sha256,
        .rsa_pss_rsae_sha384, .rsa_pkcs1_sha384 => Sha384,
        .rsa_pss_rsae_sha512, .rsa_pkcs1_sha512 => Sha512,
        else => @compileError("bad scheme"),
    };
}

pub fn dupe(buf: []u8, data: []const u8) ![]u8 {
    if (buf.len < data.len) {
        return error.BufferUndersize;
    }
    @memcpy(buf[0..data.len], data);
    return buf[0..data.len];
}

pub fn dupeMin(buf: []u8, data: []const u8) []u8 {
    const n = @min(data.len, buf.len);
    @memcpy(buf[0..n], data[0..n]);
    return buf[0..n];
}

pub const DhKeyPair = struct {
    x25519_kp: X25519.KeyPair = undefined,
    secp256r1_kp: EcdsaP256Sha256.KeyPair = undefined,
    secp384r1_kp: EcdsaP384Sha384.KeyPair = undefined,
    ml_kem768: MLKem768.KeyPair = undefined,

    secp256r1_pk_buf: [EcdsaP256Sha256.PublicKey.uncompressed_sec1_encoded_length]u8 = undefined, //65 bytes
    secp384r1_pk_buf: [EcdsaP384Sha384.PublicKey.uncompressed_sec1_encoded_length]u8 = undefined, //97
    ml_kem768_pk_buf: [MLKem768.PublicKey.encoded_length + X25519.public_length]u8 = undefined, // 1216
    shared_key_buf: [64]u8 = undefined,

    pub const seed_len = 32 + 32 + 48 + 64 + 64;

    pub fn init(seed: [seed_len]u8, named_groups: []const proto.NamedGroup) !DhKeyPair {
        var kp: DhKeyPair = .{};
        for (named_groups) |ng|
            switch (ng) {
                .x25519 => kp.x25519_kp = X25519.KeyPair.generateDeterministic(seed[0..][0..X25519.seed_length].*),
                .secp256r1 => kp.secp256r1_kp = try EcdsaP256Sha256.KeyPair.generateDeterministic(seed[32..][0..EcdsaP256Sha256.KeyPair.seed_length].*),
                .secp384r1 => kp.secp384r1_kp = try EcdsaP384Sha384.KeyPair.generateDeterministic(seed[32 + 32 ..][0..EcdsaP384Sha384.KeyPair.seed_length].*),
                .x25519_ml_kem768 => kp.ml_kem768 = try MLKem768.KeyPair.generateDeterministic(seed[32 + 32 + 48 + 64 ..][0..MLKem768.seed_length].*),
                else => return error.TlsIllegalParameter,
            };
        return kp;
    }

    // x25519: 32,  secp256r1: 32, secp384r1: 48, x25519_ml_kem768: 64
    pub fn sharedKey(self: *DhKeyPair, named_group: proto.NamedGroup, server_pub_key: []const u8) ![]const u8 {
        return switch (named_group) {
            .x25519 => {
                if (server_pub_key.len != X25519.public_length)
                    return error.TlsIllegalParameter;
                self.shared_key_buf[0..32].* = try X25519.scalarmult(
                    self.x25519_kp.secret_key,
                    server_pub_key[0..X25519.public_length].*,
                );
                return self.shared_key_buf[0..32];
            },
            .secp256r1 => {
                const pk = try EcdsaP256Sha256.PublicKey.fromSec1(server_pub_key);
                const mul = try pk.p.mulPublic(self.secp256r1_kp.secret_key.bytes, .big);
                self.shared_key_buf[0..32].* = mul.affineCoordinates().x.toBytes(.big);
                return self.shared_key_buf[0..32];
            },
            .secp384r1 => {
                const pk = try EcdsaP384Sha384.PublicKey.fromSec1(server_pub_key);
                const mul = try pk.p.mulPublic(self.secp384r1_kp.secret_key.bytes, .big);
                self.shared_key_buf[0..48].* = mul.affineCoordinates().x.toBytes(.big);
                return self.shared_key_buf[0..48];
            },
            .x25519_ml_kem768 => {
                const hksl = crypto.kem.ml_kem.MLKem768.ciphertext_length;
                const xksl = hksl + crypto.dh.X25519.public_length;
                if (server_pub_key.len != xksl) return error.TlsIllegalParameter;

                const hsk = self.ml_kem768.secret_key.decaps(server_pub_key[0..hksl]) catch
                    return error.TlsDecryptFailure;
                const xsk = crypto.dh.X25519.scalarmult(self.x25519_kp.secret_key, server_pub_key[hksl..xksl].*) catch
                    return error.TlsDecryptFailure;
                self.shared_key_buf = (hsk ++ xsk);
                return &self.shared_key_buf;
            },
            else => return error.TlsIllegalParameter,
        };
    }

    // Returns 32, 65, 97 or 1216 bytes ml_kem
    pub fn publicKey(self: *DhKeyPair, named_group: proto.NamedGroup) ![]const u8 {
        return switch (named_group) {
            .x25519 => &self.x25519_kp.public_key,
            .secp256r1 => {
                self.secp256r1_pk_buf = self.secp256r1_kp.public_key.toUncompressedSec1();
                return &self.secp256r1_pk_buf;
            },
            .secp384r1 => {
                self.secp384r1_pk_buf = self.secp384r1_kp.public_key.toUncompressedSec1();
                return &self.secp384r1_pk_buf;
            },
            .x25519_ml_kem768 => {
                self.ml_kem768_pk_buf = self.ml_kem768.public_key.toBytes() ++ self.x25519_kp.public_key;
                return &self.ml_kem768_pk_buf;
            },
            else => return error.TlsIllegalParameter,
        };
    }
};

const testing = std.testing;
const testu = @import("testu.zig");

test "DhKeyPair.x25519" {
    var seed: [DhKeyPair.seed_len]u8 = undefined;
    testu.fill(&seed);
    const server_pub_key = &testu.hexToBytes("3303486548531f08d91e675caf666c2dc924ac16f47a861a7f4d05919d143637");
    const expected = &testu.hexToBytes(
        \\ F1 67 FB 4A 49 B2 91 77  08 29 45 A1 F7 08 5A 21
        \\ AF FE 9E 78 C2 03 9B 81  92 40 72 73 74 7A 46 1E
    );
    var kp = try DhKeyPair.init(seed, &.{.x25519});
    try testing.expectEqualSlices(u8, expected, try kp.sharedKey(.x25519, server_pub_key));
}

test "CertificateBuilder.makeCertificateVerify ed25519" {
    // Bundle is unused by makeCertificateVerify (it only signs the
    // transcript with cert_key_pair.key), so an empty one is fine here.
    var cert_key_pair = CertKeyPair{
        .bundle = .{ .map = .{}, .bytes = .empty },
        .key = try PrivateKey.parsePem(@embedFile("testdata/ed25519_private_key.pem")),
    };
    var transcript = Transcript{};
    var prng = std.Random.DefaultPrng.init(0);
    const cb = CertificateBuilder{
        .cert_key_pair = &cert_key_pair,
        .transcript = &transcript,
        .side = .server,
        .rng = prng.random(),
    };

    var buf: [256]u8 = undefined;
    var w = record.Writer.init(&buf);
    try cb.makeCertificateVerify(&w);

    // Decode the message as a peer would off the wire and check the
    // signature verifies against the key's own public key.
    var d = record.Decoder.init(.handshake, w.buffered()[4..]); // skip 1-byte type + u24 length header
    const signature_scheme = try d.decode(proto.SignatureScheme);
    try testing.expectEqual(.ed25519, signature_scheme);
    const signature = try d.slice(try d.decode(u16));

    const Eddsa = crypto.sign.Ed25519;
    const sig = Eddsa.Signature.fromBytes(signature[0..Eddsa.Signature.encoded_length].*);
    try sig.verify(transcript.serverCertificateVerify(), cert_key_pair.key.key.ed25519.public_key);
}

/// Signs an empty server transcript with `key_pem` and returns the decoded
/// CertificateVerify body, so a test can check the signature the peer sees.
fn testCertificateVerify(
    key_pem: []const u8,
    buf: []u8,
    transcript: *Transcript,
) !struct { proto.SignatureScheme, []const u8 } {
    // Bundle is unused by makeCertificateVerify (it only signs the
    // transcript with cert_key_pair.key), so an empty one is fine here.
    const key = try PrivateKey.parsePem(key_pem);
    var cert_key_pair = CertKeyPair{
        .bundle = .{ .map = .{}, .bytes = .empty },
        .key = key,
        // The ecdsa branch signs with this cached pair, not with `key`.
        .ecdsa_key_pair = try CertKeyPair.EcdsaKeyPair.init(key),
    };
    var prng = std.Random.DefaultPrng.init(0);
    const cb = CertificateBuilder{
        .cert_key_pair = &cert_key_pair,
        .transcript = transcript,
        .side = .server,
        .rng = prng.random(),
    };

    var w = record.Writer.init(buf);
    try cb.makeCertificateVerify(&w);

    // Decode as a peer would off the wire; skip 1-byte type + u24 length.
    var d = record.Decoder.init(.handshake, w.buffered()[4..]);
    const scheme = try d.decode(proto.SignatureScheme);
    return .{ scheme, try d.slice(try d.decode(u16)) };
}

test "CertificateBuilder.makeCertificateVerify ecdsa" {
    var transcript = Transcript{};
    var buf: [256]u8 = undefined;
    const scheme, const signature = try testCertificateVerify(
        @embedFile("testdata/ec_prime256v1_private_key.pem"),
        &buf,
        &transcript,
    );
    try testing.expectEqual(.ecdsa_secp256r1_sha256, scheme);

    const Ecdsa = crypto.sign.ecdsa.EcdsaP256Sha256;
    const pk = try PrivateKey.parsePem(@embedFile("testdata/ec_prime256v1_private_key.pem"));
    const secret_key = try Ecdsa.SecretKey.fromBytes(
        pk.key.ecdsa[0..Ecdsa.SecretKey.encoded_length].*,
    );
    const key_pair = try Ecdsa.KeyPair.fromSecretKey(secret_key);
    const sig = try Ecdsa.Signature.fromDer(signature);
    try sig.verify(transcript.serverCertificateVerify(), key_pair.public_key);
}

test "CertificateBuilder.makeCertificateVerify rsa" {
    var transcript = Transcript{};
    var buf: [1024]u8 = undefined;
    const scheme, const signature = try testCertificateVerify(
        @embedFile("testdata/rsa_private_key.pem"),
        &buf,
        &transcript,
    );
    try testing.expectEqual(.rsa_pss_rsae_sha256, scheme);

    const pk = try PrivateKey.parsePem(@embedFile("testdata/rsa_private_key.pem"));
    const Pss = rsa.Pss(crypto.hash.sha2.Sha256);
    const sig = Pss.Signature{ .bytes = signature };
    try sig.verify(transcript.serverCertificateVerify(), pk.key.rsa.public, null);
}

test "bettertls test cases" {
    const builtin = @import("builtin");
    // takes some time, run it only in release mode
    if (builtin.mode == .debug) return error.SkipZigTest;

    const base64 = std.base64.standard.decoderWithIgnore(" \t\r\n");
    const now_sec = 1797678345;
    const gpa = testing.allocator;
    const io = testing.io;
    const print_results = false;

    const TestCase = struct {
        // `id` is used in the export format; `testId` is what `get-test` prints.
        // Accept either so the same binary works for both schemas.
        id: ?u32 = null,
        testId: ?u32 = null,

        // `expected` is the export field; `expectedResult` is the get-test field.
        expected: ?[]const u8 = null,
        expectedResult: ?[]const u8 = null,

        // Always present in pathbuilding cases, base64 DER, leaf-first.
        certificates: [][]const u8,

        requiredFeatures: [][]const u8 = &.{},
        hostname: []const u8,

        fn number(self: @This()) u32 {
            return self.id orelse self.testId orelse 0;
        }
        fn result(self: @This()) []const u8 {
            return self.expected orelse self.expectedResult orelse "?";
        }
    };

    const Suite = struct {
        testCases: []TestCase,
    };

    const TestsJson = struct {
        trustRoot: []const u8,
        suites: struct {
            pathbuilding: ?Suite = null,
            nameconstraints: ?Suite = null,
        },
    };

    const json_data = try std.Io.Dir.cwd().readFileAlloc(
        io,
        "src/testdata/bettertls_tests.json",
        gpa,
        .limited(100 * 1024 * 1024),
    );
    defer gpa.free(json_data);
    const tests = try std.json.parseFromSlice(TestsJson, gpa, json_data, .{
        .ignore_unknown_fields = true,
    });
    defer tests.deinit();

    var root_ca: Certificate.Bundle = .empty;
    defer root_ca.deinit(gpa);
    {
        const encoded_cert = tests.value.trustRoot;
        const decoded_start: u32 = @intCast(root_ca.bytes.items.len);
        const decoded_size_upper_bound = encoded_cert.len / 4 * 3;
        try root_ca.bytes.ensureUnusedCapacity(gpa, decoded_size_upper_bound);
        const dest_buf = root_ca.bytes.allocatedSlice()[decoded_start..];
        root_ca.bytes.items.len += try base64.decode(dest_buf, encoded_cert);
        try root_ca.parseCert(gpa, decoded_start, now_sec);
    }

    const supported_features = [_][]const u8{
        "BRANCHING",
        "INVALID_REASON_EXPIRED",
        "INVALID_REASON_DEPRECATED_CRYPTO",
        "INVALID_REASON_NOT_A_CA",
        "INVALID_REASON_MISSING_BASIC_CONSTRAINTS",
        "INVALID_REASON_NAME_CONSTRAINTS",
        "INVALID_REASON_BAD_EKU",
    };

    // for each pathbuilding test case
    for (tests.value.suites.pathbuilding.?.testCases) |tc| {
        const test_id = tc.number();
        const expected = std.mem.eql(u8, tc.result(), "ACCEPT");

        //if (test_id != 8) continue;

        var supported: bool = true;
        for (tc.requiredFeatures) |rf| {
            supported = supported and brk: {
                for (supported_features) |sf| {
                    if (std.mem.eql(u8, rf, sf)) break :brk true;
                }
                break :brk false;
            };
        }
        if (!supported) {
            if (print_results) {
                std.debug.print("{} skip ", .{test_id});
                for (tc.requiredFeatures) |rf| outer: {
                    for (supported_features) |sf| {
                        if (std.mem.eql(u8, rf, sf)) break :outer;
                    }
                    std.debug.print("{s} ", .{rf});
                }
                std.debug.print("\n", .{});
            }
            continue;
        }

        const actual = if (testCertificates(root_ca, now_sec, tc.certificates, tc.hostname)) |_| true else |_| false;

        if (print_results) {
            std.debug.print("{} {} count: {}", .{ test_id, expected == actual, tc.certificates.len });
            if (actual != expected) std.debug.print(" FAILED {} {}", .{ expected, actual });
            std.debug.print("\n", .{});
        }
        try testing.expect(actual == expected);
    }

    for (tests.value.suites.nameconstraints.?.testCases) |tc| {
        const test_id = tc.number();
        const expected = std.mem.eql(u8, tc.result(), "ACCEPT");

        //if (test_id != 9999) continue;
        if (test_id == 8795 or test_id == 8796) continue;

        const actual = if (testCertificates(root_ca, now_sec, tc.certificates, tc.hostname)) |_| true else |_| brk: {
            //std.debug.print("testCertificates {}\n", .{err});
            break :brk false;
        };

        if (actual != expected) {
            std.debug.print("{} {} count: {}", .{ test_id, expected == actual, tc.certificates.len });
            if (actual != expected) std.debug.print(" FAILED {} {}", .{ expected, actual });
            std.debug.print("\n", .{});
        }

        try testing.expect(actual == expected);
    }
}

fn testCertificates(root_ca: Certificate.Bundle, now_sec: u32, certificates: [][]const u8, hostname: []const u8) !void {
    const base64 = std.base64.standard.decoderWithIgnore(" \t\r\n");

    var cert_buffer: [4096 * 16]u8 = undefined;
    var w = std.Io.Writer.fixed(&cert_buffer);
    try w.writeInt(u24, 0, .big);
    for (certificates) |buf| {
        const len = try base64.decode(w.unusedCapacitySlice()[3..], buf);
        try w.writeInt(u24, @intCast(len), .big);
        w.advance(len);
    }
    const certs_len = w.buffered().len;
    w = std.Io.Writer.fixed(&cert_buffer);
    try w.writeInt(u24, @intCast(certs_len - 3), .big);

    var d: record.Decoder = .init(.handshake, cert_buffer[0..certs_len]);
    var parser: CertificateParser = .{
        .root_ca = root_ca,
        .host = hostname,
        .now_sec = now_sec,
    };
    return parser.parseCertificate(&d, .tls_1_2);
}
