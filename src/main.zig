const std = @import("std");
const Tunnel = @import("tunnel.zig");

pub fn main(init: std.process.Init) !void {
    const allocator = std.heap.page_allocator;

    const mode: Tunnel.Mode = findMode: {
        var argv = init.minimal.args.iterate();
        while (argv.next()) |arg| {
            if (std.mem.eql(u8, arg, "client")) break :findMode .client;
        }
        break :findMode .server;
    };

    const stream = if (mode == .client)
        try std.Io.net.HostName.connect(try std.Io.net.HostName.init("127.0.0.1"), init.io, 1337, .{ .mode = .stream })
    else server: {
        std.debug.print("Listenning...\n", .{});
        const address = try std.Io.net.IpAddress.parse("0.0.0.0", 1337);
        var server = try address.listen(
            init.io,
            .{ .reuse_address = true },
        );
        defer server.deinit(init.io);

        const client = try server.accept(init.io);
        std.debug.print("Accepted!\n", .{});
        break :server client;
    };

    var tunnel = Tunnel.init(init.io, allocator, stream, null);
    defer tunnel.deinit();

    // try tunnel.addAllowed([1]u8{0} ** 32); // handshake will fail

    try tunnel.keyExchange(mode);
    std.debug.print("Handshake OK\n", .{});

    _ = try tunnel.writeFrame(if (mode == .client) "Hello from Client!" else "Hello from Server!");
    std.debug.print("Sent data\n", .{});
    const data = try tunnel.readFrame(allocator);
    defer allocator.free(data);
    std.debug.print("Received: {s}\n", .{data});
}
