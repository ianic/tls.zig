const std = @import("std");
const tls = @import("tls");
const assert = std.debug.assert;
const Allocator = std.mem.Allocator;

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;
    const args = try init.minimal.args.toSlice(init.arena.allocator());

    const url = if (args.len > 1) args[1] else "https://www.lutrija.hr";
    const uri = try std.Uri.parse(url);
    const host = uri.host.?.percent_encoded;
    const port = 443;

    // Load system root certificates
    var root_ca = try tls.config.cert.fromSystem(gpa, io);
    defer root_ca.deinit(gpa);
    var diagnostic: tls.config.Client.Diagnostic = .{};

    // Establish tcp connection
    const host_name = try std.Io.net.HostName.init(host);
    var tcp = try host_name.connect(io, port, .{ .mode = .stream });
    defer tcp.close(io);

    var tcp_reader_buf: [tls.input_buffer_len]u8 = undefined;
    var tcp_writer_buf: [tls.output_buffer_len]u8 = undefined;
    var tcp_reader = tcp.reader(io, &tcp_reader_buf);
    var tcp_writer = tcp.writer(io, &tcp_writer_buf);

    const rng_impl: std.Random.IoSource = .{ .io = io };
    // Upgrade tcp connection to tls
    var conn = tls.client(&tcp_reader.interface, &tcp_writer.interface, .{
        .host = host,
        .root_ca = root_ca,
        .diagnostic = &diagnostic,
        .now = std.Io.Clock.real.now(io),
        .rng = rng_impl.interface(),
    }) catch |err| return switch (err) {
        error.ReadFailed => tcp_reader.err orelse err,
        error.WriteFailed => tcp_writer.err orelse err,
        else => err,
    };

    // conn.output.buffer = conn.output.buffer[0..62];
    // std.debug.print("conn output buffer: {}\n", .{conn.output.buffer.len});

    { // Send http GET request
        var buf: [256]u8 = undefined;
        const req = try std.fmt.bufPrint(&buf, "GET / HTTP/1.1\r\nHost: {s}\r\nConnection: close\r\n\r\n", .{host});
        conn.writeAll(req) catch |err| return switch (err) {
            error.WriteFailed => tcp_writer.err orelse err,
            else => err,
        };
    }

    // Buffer must be big enough for http headers
    var http_reader_buf: [4096]u8 = undefined;
    var http_reader = conn.reader(&http_reader_buf);
    readHttpResponse(gpa, &http_reader.interface) catch |err| return switch (err) {
        // The Io.Reader interface reports the generic error; walk down the
        // layers until one of them says what actually happened.
        error.ReadFailed => brk: {
            const tls_err = http_reader.err orelse break :brk err;
            if (tls_err != error.ReadFailed) break :brk tls_err;
            break :brk tcp_reader.err orelse tls_err;
        },
        else => err,
    };

    conn.close() catch |err| return switch (err) {
        error.WriteFailed => tcp_writer.err orelse err,
        else => err,
    };
}

fn readHttpResponse(gpa: Allocator, rdr: *std.Io.Reader) !void {

    // Find headers length
    const header_length = while (true) {
        try rdr.fillMore();
        var hp: std.http.HeadParser = .{};
        const n = hp.feed(rdr.buffered());
        if (hp.state == .finished) break n;
    };

    // Iterate headers and find content length
    var content_length: ?usize = null;
    var chunked: bool = false;
    var header_iter: std.http.HeaderIterator = .init(try rdr.take(header_length));
    while (header_iter.next()) |h| {
        if (std.ascii.eqlIgnoreCase("content-length", h.name)) {
            content_length = try std.fmt.parseInt(usize, h.value, 10);
        }
        if (std.ascii.eqlIgnoreCase("transfer-encoding", h.name)) {
            if (std.ascii.eqlIgnoreCase("chunked", h.value)) {
                chunked = true;
            }
        }
        //std.debug.print("{s} => {s}\n", .{ h.name, h.value });
    }

    std.debug.print(
        "header length: {}, content length: {any}, chunked: {}\n",
        .{ header_length, content_length, chunked },
    );

    if (chunked) {
        var body_bytes: usize = 0;
        var chunks_count: usize = 0;

        while (true) {
            var cp: std.http.ChunkParser = .init;
            if (rdr.bufferedLen() > 0) {
                const b = try rdr.peekByte();
                if (b == '\r' or b == '\n')
                    cp.state = .data_suffix;
            }
            const n = cp.feed(rdr.buffered());
            if (cp.state == .invalid) return error.InvalidChunk;
            if (n < rdr.bufferedLen()) {
                assert(cp.state == .data);
                _ = try rdr.take(n);
                if (cp.chunk_len == 0) break; // last chunk
                body_bytes += cp.chunk_len;
                chunks_count += 1;
                const chunk_body = try rdr.readAllocAll(gpa, cp.chunk_len);
                defer gpa.free(chunk_body);

                if (cp.chunk_len >= 7)
                    std.debug.print("chunk {d:>6} bytes  ... {s}\n", .{ cp.chunk_len, chunk_body[chunk_body.len - 7 ..] });
                if (rdr.bufferedLen() != 0)
                    continue;
            }
            try rdr.fillMore();
        }
        std.debug.print("chunked in {} chunks {} bytes\n", .{ chunks_count, body_bytes });
    } else if (content_length) |ct| {
        if (ct > 0) {
            const body = try rdr.readAllocAll(gpa, ct);
            defer gpa.free(body);
        }
    } else {
        while (true) {
            const data = rdr.buffered();
            std.debug.print("{s}", .{data});
            rdr.toss(data.len);
            try rdr.fillMore();
        }
    }
}
