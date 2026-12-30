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

    allow_common_name_fallback: bool = true,

    // Finds path through certificates from target to the trusted anchor
    // Ref: https://medium.com/@sleevi_/path-building-vs-path-verifying-the-chain-of-pain-9fbab861d7d6
    // https://github.com/Netflix/bettertls
    const CertPathFinder = struct {
        certificates: []Certificate.Parsed,
        root_ca: *Certificate.Bundle,
        now_sec: i64,
        // Protect against malicious chain
        signature_check_budget: usize = 100,

        fn find(self: *@This(), current: Certificate.Parsed, marked: u64) !bool {
            // If the current is trusted anchor we have valid chain
            if (self.root_ca.verify(current, self.now_sec)) {
                return true;
            } else |_| {}
            for (self.certificates[1..], 1..) |intermediate, idx| {
                const mask: u64 = @as(u64, 1) << @intCast(idx);
                if ((marked & mask) > 0) continue; // already in the path
                if (self.signature_check_budget == 0) return error.SignatureCheckBudget;
                if (current.verify(intermediate, self.now_sec)) {
                    self.signature_check_budget -= 1;
                    if (try self.find(intermediate, marked | mask)) {
                        return true;
                    }
                } else |err| switch (err) {
                    // verify exists before signature check
                    error.CertificateIssuerMismatch,
                    error.CertificateNotYetValid,
                    error.CertificateExpired,
                    => {},
                    else => self.signature_check_budget -= 1,
                }
            }
            return false;
        }
    };

    pub fn parseCertificate(h: *CertificateParser, d: *record.Decoder, tls_version: proto.Version) !void {
        if (tls_version == .tls_1_3) {
            const request_context = try d.decode(u8);
            if (request_context != 0) return error.TlsIllegalParameter;
        }
        // In current implementation all certificates must fit into single record.
        // (36 is max in bettertls tests)
        var parsed_certs_buf: [36]Certificate.Parsed = undefined;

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
            const parsed = (Certificate{ .buffer = crt, .index = 0 }).parse() catch |err| {
                if (certs_count == 0) return err;
                continue;
            };
            if (certs_count == 0) {
                // Verify target certificate
                if (!h.skip_verify and h.host.len > 0) {
                    if (!h.allow_common_name_fallback and parsed.subjectAltName().len == 0)
                        return error.CertificateHostMismatch;
                    try parsed.verifyHostName(h.host);
                }
                h.pub_key = try dupe(&h.pub_key_buf, parsed.pubKey());
                h.pub_key_algo = parsed.pub_key_algo;
            } else {
                // Verify intermediate certificate
                const ext = try CertificateExtensions.parse(parsed);
                if (!ext.validIntermediate() or
                    !try ext.validNameConstraints(parsed_certs_buf[0]))
                    continue;
            }
            if (certs_count >= parsed_certs_buf.len) return error.TlsDecodeError;
            parsed_certs_buf[certs_count] = parsed;
            certs_count += 1;
        }
        if (h.skip_verify) return;
        if (certs_count == 0) return error.CertificateIssuerNotFound;

        var finder = CertPathFinder{
            .certificates = parsed_certs_buf[0..certs_count],
            .root_ca = &h.root_ca,
            .now_sec = h.now_sec,
        };
        if (!try finder.find(parsed_certs_buf[0], 1))
            return error.CertificateIssuerNotFound;
    }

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
        fn accept(self: @This()) bool {
            return std.mem.eql(u8, self.result(), "ACCEPT");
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

    for (tests.value.suites.pathbuilding.?.testCases) |tc| {
        const test_id = tc.number();
        const actual = try testCertificates(root_ca, now_sec, tc.certificates, tc.hostname);
        if (print_results) {
            const expected = tc.accept();
            std.debug.print("{} {} count: {}", .{ test_id, expected == actual, tc.certificates.len });
            if (actual != expected) std.debug.print(" FAILED {} {}", .{ expected, actual });
            std.debug.print("\n", .{});
        }
        try testing.expect(actual == tc.accept());
    }
    for (tests.value.suites.nameconstraints.?.testCases) |tc| {
        const test_id = tc.number();
        if (test_id == 8795 or test_id == 8796) continue;
        const actual = try testCertificates(root_ca, now_sec, tc.certificates, tc.hostname);
        try testing.expect(actual == tc.accept());
    }
}

fn testCertificates(root_ca: Certificate.Bundle, now_sec: u32, certificates: [][]const u8, hostname: []const u8) !bool {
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
        .allow_common_name_fallback = false,
    };
    parser.parseCertificate(&d, .tls_1_2) catch |err| switch (err) {
        error.CertificateIssuerNotFound,
        error.CertificateHostMismatch,
        error.SignatureCheckBudget,
        => return false,
        else => return err,
    };
    return true;
}

const CertificateExtensions = struct {
    basic_constraints: ?struct {
        is_ca: bool = false,
    } = null,
    key_usage: ?packed struct(u8) {
        crl_sign: bool = false,
        encipher_only: bool = false,
        cert_sign: bool = false,
        key_agreement: bool = false,
        data_encipherment: bool = false,
        key_encipherment: bool = false,
        content_commitment: bool = false,
        digital_signature: bool = false,
    } = null,
    ext_key_usage: ?packed struct(u8) {
        server_auth: bool = false,
        client_auth: bool = false,
        code_signing: bool = false,
        email_protection: bool = false,
        time_stamping: bool = false,
        ocsp_signing: bool = false,
        any: bool = false,
        unknown: bool = false,
    } = null,
    name_constraints_buf: ?[]const u8 = null,

    fn validIntermediate(result: @This()) bool {
        return (result.basic_constraints != null and result.basic_constraints.?.is_ca) and
            (result.key_usage != null and result.key_usage.?.cert_sign) and
            // If key usage extension is not empty it must include server_auth purpose
            (result.ext_key_usage == null or result.ext_key_usage.?.server_auth);
    }

    fn validNameConstraints(self: @This(), target: Certificate.Parsed) !bool {
        const name_constraints = self.name_constraints_buf orelse return true;
        var index: u32 = 0;
        while (index < name_constraints.len) {
            const subtrees = try der.Element.parse(name_constraints, index);
            index = subtrees.slice.end;

            const kind: NameConstraintType = @bitCast(@backingInt(subtrees.identifier));
            var tgt_iter: NamesIterator = .init(target.subjectAltName(), null);
            while (try tgt_iter.next()) |tgt| {
                var iter: NamesIterator = .init(name_constraints[subtrees.slice.start..subtrees.slice.end], tgt.tag);
                switch (kind) {
                    .permitted => {
                        var permitted_count: ?usize = null;
                        while (try iter.next()) |per| {
                            permitted_count = permitted_count orelse 0;
                            if (tgt.match(per)) permitted_count = permitted_count.? + 1;
                        }
                        // If there is any permitted name constraint for that tag, it must match at least one.
                        if (permitted_count) |pc|
                            if (pc == 0) return false;
                    },
                    .excluded => {
                        while (try iter.next()) |exc| {
                            // Should not match any excluded name constraint.
                            if (tgt.match(exc))
                                return false;
                        }
                    },
                    else => {},
                }
            }
        }
        return true;
    }

    const NameConstraintType = enum(u8) {
        permitted = 0xa0,
        excluded = 0xa1,
        _,
    };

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

    const NamesIterator = struct {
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

    fn parse(parsed: Certificate.Parsed) !CertificateExtensions {
        var result: CertificateExtensions = .{};
        if (parsed.version == .v1 or
            parsed.pub_key_slice.end >= parsed.message_slice.end)
            return result;

        const cert_bytes = parsed.certificate.buffer[parsed.certificate.index..];
        const outer_extensions = try der.Element.parse(cert_bytes, parsed.pub_key_slice.end);
        if (outer_extensions.identifier.tag == .bitstring) {
            const extensions = try der.Element.parse(cert_bytes, outer_extensions.slice.start);
            var ext_i = extensions.slice.start;
            while (ext_i < extensions.slice.end) {
                const extension = try der.Element.parse(cert_bytes, ext_i);
                ext_i = extension.slice.end;
                const oid_elem = try der.Element.parse(cert_bytes, extension.slice.start);

                const ext_id = parseEnum(ExtensionId, cert_bytes, oid_elem) catch |err| switch (err) {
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
                            const syntax = try der.Element.parse(cert_bytes, ext_bytes_elem.slice.start);
                            if (syntax.identifier.tag == .sequence and syntax.slice.end - syntax.slice.start > 0) {
                                const val = try der.Element.parse(cert_bytes, syntax.slice.start);
                                if (val.identifier.tag == .boolean and val.slice.end - val.slice.start >= 1) {
                                    result.basic_constraints = .{
                                        .is_ca = cert_bytes[val.slice.start..val.slice.end][0] == 0xff,
                                    };
                                }
                            }
                        }
                    },
                    .key_usage => {
                        if (ext_bytes_elem.identifier.tag == .octetstring) {
                            const key_usage = try der.Element.parse(cert_bytes, ext_bytes_elem.slice.start);
                            if (key_usage.identifier.tag == .bitstring and key_usage.slice.end - key_usage.slice.start == 2) {
                                result.key_usage = @bitCast(cert_bytes[key_usage.slice.start..][1]);
                            }
                        }
                    },
                    .ext_key_usage => {
                        if (ext_bytes_elem.identifier.tag == .octetstring) {
                            const key_purpose_ids = try der.Element.parse(cert_bytes, ext_bytes_elem.slice.start);
                            if (key_purpose_ids.identifier.tag == .sequence) {
                                var kp_i = key_purpose_ids.slice.start;
                                while (kp_i < key_purpose_ids.slice.end) {
                                    const key_purpose_id = try der.Element.parse(cert_bytes, kp_i);
                                    kp_i = key_purpose_id.slice.end;
                                    if (key_purpose_id.identifier.tag == .object_identifier) {
                                        const key_purpose = try parseEnum(KeyPurpose, cert_bytes, key_purpose_id);
                                        result.ext_key_usage = result.ext_key_usage orelse .{};
                                        result.ext_key_usage = @bitCast(@as(u8, 1) << @backingInt(key_purpose) | @backingInt(result.ext_key_usage.?));
                                    }
                                }
                            }
                        }
                    },
                    .name_constraints => {
                        if (ext_bytes_elem.identifier.tag == .octetstring) {
                            const name_constraints = try der.Element.parse(cert_bytes, ext_bytes_elem.slice.start);
                            if (name_constraints.identifier.tag == .sequence) {
                                result.name_constraints_buf = cert_bytes[name_constraints.slice.start..name_constraints.slice.end];
                            }
                        }
                    },
                    else => continue,
                }
            }
        }

        return result;
    }

    const KeyPurpose = enum(u3) {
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
    };

    const ParseEnumError = error{ CertificateFieldHasWrongDataType, CertificateHasUnrecognizedObjectId };

    fn parseEnum(comptime E: type, bytes: []const u8, element: der.Element) ParseEnumError!E {
        if (element.identifier.tag != .object_identifier)
            return error.CertificateFieldHasWrongDataType;
        const oid_bytes = bytes[element.slice.start..element.slice.end];
        return E.map.get(oid_bytes) orelse return error.CertificateHasUnrecognizedObjectId;
    }

    // moved from Certificate to add name constraints
    const ExtensionId = enum {
        subject_key_identifier,
        key_usage,
        private_key_usage_period,
        subject_alt_name,
        issuer_alt_name,
        basic_constraints,
        crl_number,
        certificate_policies,
        authority_key_identifier,
        msCertsrvCAVersion,
        commonName,
        ext_key_usage,
        crl_distribution_points,
        info_access,
        entrustVersInfo,
        enroll_certtype,
        pe_logotype,
        netscape_cert_type,
        netscape_comment,
        name_constraints,

        pub const map = std.StaticStringMap(ExtensionId).initComptime(.{
            .{ &.{ 0x55, 0x04, 0x03 }, .commonName },
            .{ &.{ 0x55, 0x1D, 0x01 }, .authority_key_identifier },
            .{ &.{ 0x55, 0x1D, 0x07 }, .subject_alt_name },
            .{ &.{ 0x55, 0x1D, 0x0E }, .subject_key_identifier },
            .{ &.{ 0x55, 0x1D, 0x0F }, .key_usage },
            .{ &.{ 0x55, 0x1D, 0x0A }, .basic_constraints },
            .{ &.{ 0x55, 0x1D, 0x10 }, .private_key_usage_period },
            .{ &.{ 0x55, 0x1D, 0x11 }, .subject_alt_name },
            .{ &.{ 0x55, 0x1D, 0x12 }, .issuer_alt_name },
            .{ &.{ 0x55, 0x1D, 0x13 }, .basic_constraints },
            .{ &.{ 0x55, 0x1D, 0x14 }, .crl_number },
            .{ &.{ 0x55, 0x1D, 0x1E }, .name_constraints },
            .{ &.{ 0x55, 0x1D, 0x1F }, .crl_distribution_points },
            .{ &.{ 0x55, 0x1D, 0x20 }, .certificate_policies },
            .{ &.{ 0x55, 0x1D, 0x23 }, .authority_key_identifier },
            .{ &.{ 0x55, 0x1D, 0x25 }, .ext_key_usage },
            .{ &.{ 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x15, 0x01 }, .msCertsrvCAVersion },
            .{ &.{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01 }, .info_access },
            .{ &.{ 0x2A, 0x86, 0x48, 0x86, 0xF6, 0x7D, 0x07, 0x41, 0x00 }, .entrustVersInfo },
            .{ &.{ 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x14, 0x02 }, .enroll_certtype },
            .{ &.{ 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x0c }, .pe_logotype },
            .{ &.{ 0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x42, 0x01, 0x01 }, .netscape_cert_type },
            .{ &.{ 0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x42, 0x01, 0x0d }, .netscape_comment },
        });
    };
};
