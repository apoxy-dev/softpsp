# softpsp

softpsp is the SoftPSP data path for Apoxy VPC Tunnels v2. It does PSP
encryption and decryption in user space, and moves overlay packets through a
TUN (L3) device.

## Status

Early. The code comes from [apoxy-dev/icx](https://github.com/apoxy-dev/icx)
(with its history). The v2 PSP handler is not written yet. The API can change
without notice.

## Packages

| Package | Contents |
| --- | --- |
| `psp` | PSP tunnel-mode packet codec, key derivation (AES-CMAC KDF) and the SPI master key index. |
| `interop` | Checks of `psp` against the [google/psp](https://github.com/google/psp) reference code. |
| `engine` | Packet engine. Receive SA rows: SPI lookup, decryption, VNI, source, packet limit and replay checks. Receive queues: each SA has one owner queue, and other queues hand its packets to it. Transmit SAs. Trunk SAs between two relays: no VNI and no source check, so Receive and Open accept none of their packets; the relay opens them itself. Routes (cryptokey routing): inner prefix to peer, for the send side and the source check; changes are one route at a time. |
| `keys` | Receiver-created SAs: two master keys and their regular change, offers, rekeys, revokes, and the transmit SAs of a sender. |
| `replay` | RFC 6479 anti-replay window on the 32-bit sequence number. |
| `vtep` | Datapath contract and drivers: `tun`, `netstack`, `afxdp`. |
| `tun` | Linux TUN device with virtio-net offload (TSO, USO, GSO, GRO) and batch I/O. |
| `forwarder` | AF_XDP forwarder between a physical NIC and a veth. |
| `filter` | XDP programs for the forwarder, and the XDP program of a PSP relay. |
| `queues`, `udp`, `veth`, `permissions`, `internal/xsk` | Helpers for the packages above. |

## Master key change

`keys.Receiver` changes its master key in `Tick` when the key is
`ReceiverConfig.MasterLifetime` old (`keys.DefaultMasterLifetime`, 1 hour). It
counts the age on the wall clock and on the monotonic clock, and the first
clock to reach the lifetime causes the change. `Rotate` makes the change at
once.

At a change at time R:

1. The receiver makes a new master key in the other SPI slot, and writes zeros
   over the bytes of the old master key.
2. Each SA of the old master key ends at R+V or at its own end, if that is
   earlier. V is min(SA lifetime, master lifetime)/4, 2.5 minutes by default.
   This applies to open peers and to closed peers.
3. Each lane of an open peer becomes due between R and R+V/2, unless it was
   due before R. The time comes from the SPI, so that many peers do not rekey
   at the same time. `Tick` gives
   the rekeys, and `Update.Ends` tells the caller that the old SAs end at R+V.
4. If the other slot still has SAs, the receiver deletes them at once and
   counts them in `Stats().Forced`. This occurs only when a change comes
   before R+V of the change before it, by `Tick` or by `Rotate`: a `Rotate`
   call, or a wall clock jump or a host sleep that makes the age reach the
   lifetime early. The change is never put off.

The guarantee: no SA of a master key opens a packet after R+V. `Tick` deletes
these SAs at its first call at or after R+V, whether or not the sender got the
new SAs, so the exact cutoff is the return of that call. A receive queue that
starts to open a packet after this return finds no SA. R+V counts on the
monotonic clock, as each SA lifetime does. Call `Tick` about once a second,
and more often than V/2, so that each lane gets its rekey before R+V. A rekey
also needs free rows in the table: one for each due lane of the peer, because
`Tick` makes the SAs of one peer together. If they do not fit, `Tick` returns
`engine.ErrFull` with the Updates that it could make, the lanes of that peer
stay due, and their old SAs still end at R+V. If V is zero (an SA lifetime or
a master lifetime of less than 4 ns), the Tick of the change deletes the old
SAs, and the open lanes get their rekeys in the same Tick, with no overlap.

Limits of the key erasure:

- Only the master key bytes become zero.
- The AES key schedules of the KDF and of each SA AEAD are freed without
  zeros.
- SA keys have copies in Requests, in the buffers of the caller and the
  transport, and in the transmit SAs of the sender. These copies stay until
  the code that holds them drops them.
- Go copies stacks when they grow, the garbage collector does not write zeros
  over freed memory, and swap or a core dump can keep keys.

So the guarantee is about the use of keys in the protocol, not about what a
person who can read the memory of the process can find.

## Tests

```sh
go build ./...
go vet ./...
go test ./...
```

The `forwarder`, `internal/xsk` and `veth` tests need root with NET_ADMIN and a
kernel with AF_XDP. The CI Unit lane leaves them out, and the privileged
Integration lane runs them (see `ci/`).

The CI Interop lane (`dagger call interop --src=.`) builds the google/psp
reference code and checks the codec against it in both directions.
`interop/testdata/vectors.json` keeps the reference output, so `go test` checks
it without the C code.

## License

- New code is AGPL-3.0-only. See [LICENSE](LICENSE).
- Files copied from icx stay under Apache-2.0. See
  [LICENSE-APACHE](LICENSE-APACHE). These files start with
  `SPDX-License-Identifier: Apache-2.0`, and the files that Apoxy changed say so.
- `replay` is from WireGuard and keeps its MIT license header.
- `tun` is the `tun` package of `golang.zx2c4.com/wireguard` at
  `v0.0.0-20231211153847-12269c276173` (Linux only). It keeps its MIT license
  headers and [tun/LICENSE](tun/LICENSE).
- The eBPF C sources in `filter/ebpf` keep their GPL-2.0 license headers.
