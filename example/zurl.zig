const std = @import("std");
const tls = @import("tls");
const cmn = @import("common.zig");

// go run ./cmd/bettertls run-tests --implementation zigtls --suite pathbuilding
// go run ./cmd/bettertls run-tests --implementation zigtls --suite pathbuilding --testCase=8
// go run ./cmd/bettertls run-tests --implementation zigtls --suite nameconstraints
// go run ./cmd/bettertls get-test --suite pathbuilding --testId 8 | jq .
// go run ./cmd/bettertls export-tests --out tests.json

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;
    const args = try init.minimal.args.toSlice(init.arena.allocator());

    const url = args[1];
    const ca_path = args[2];

    var root_ca = try tls.config.cert.fromFilePathAbsolute(gpa, io, ca_path);
    defer root_ca.deinit(gpa);

    const uri = try std.Uri.parse(url);
    const host = uri.host.?.percent_encoded;
    const port = uri.port orelse 443;

    // Establish tcp
    const host_name = try std.Io.net.HostName.init(host);
    var tcp = try host_name.connect(io, port, .{ .mode = .stream });
    defer tcp.close(io);

    // Upgrade tcp connection to tls
    var input_buf: [tls.input_buffer_len]u8 = undefined;
    var output_buf: [tls.output_buffer_len]u8 = undefined;
    var reader = tcp.reader(io, &input_buf);
    var writer = tcp.writer(io, &output_buf);
    const rng_impl: std.Random.IoSource = .{ .io = io };
    var conn = try tls.client(&reader.interface, &writer.interface, .{
        .host = host,
        .root_ca = root_ca,
        .now = std.Io.Clock.real.now(io),
        .rng = rng_impl.interface(),
        .key_log_callback = tls.config.key_log.init(init.minimal.environ),
    });

    // Send http GET request
    var buf: [64]u8 = undefined;
    const req = try std.fmt.bufPrint(&buf, "GET / HTTP/1.0\r\nHost: {s}\r\n\r\n", .{host});
    try conn.writeAll(req);

    // Print response
    while (try conn.next()) |data| {
        std.debug.print("{s}", .{data});
    }
    try conn.close();
}
