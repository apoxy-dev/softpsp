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
| `engine` | Packet engine. Receive SA rows: SPI lookup, decryption, VNI, source, packet limit and replay checks. Admit before a copy or a decrypt: a bad header or an unknown SPI drops. Receive queues: each SA has one owner queue, and other queues hand its packets to it. Transmit SAs. Trunk SAs between two relays: no VNI and no source check, so Receive and Open accept none of their packets; the relay opens them itself. A key store: the SPIs and the keys of receive SAs whose packets another data plane opens. Routes (cryptokey routing): inner prefix to peer, for the send side and the source check; changes are one route at a time. |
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
once. `NewReceiver` refuses a master lifetime that is not longer than the SA
lifetime of the table (`engine.DefaultLifetime`, 10 minutes).

At a change:

1. The receiver makes a new master key at the other master key index (bit 31
   of the SPI), and writes zeros over the bytes of the old master key.
2. The SAs of the old master key do not change. Each lane gets its usual rekey
   at 3/4 of the SA lifetime or packet limit, and the new SAs come from the new
   master key. Each SA of the old master key stays until it expires.
3. If SAs of the master key before the old one are still there, the receiver
   deletes them at once, because the new key takes their master key index. It
   counts them in `Stats().Forced`. This occurs only when a change comes less
   than one SA lifetime after the change before it: a `Rotate` call, or a wall
   clock jump or a host sleep that makes the age reach the lifetime early. The
   receiver never puts the change off.

The guarantee: after the first `Tick` at or after one SA lifetime from the
change, no SA of the old master key opens a packet. This is true also when a
rekey fails or when the sender does not get it. The receiver made each SA of
the old master key
before the change, so each such SA expires at most one SA lifetime after the
change. With an `RxTable`, the first `Tick` at or after the expiry deletes the
SA, and a receive queue that starts to open a packet after that call returns
finds no SA. With a `KeyStore`, another data plane opens the packets, and it
must stop each SA itself: at the expiry that `Peer.SAs` gives, or when
`Peer.SAs` no longer shows the SA. The expiry times count on the monotonic
clock when the calls get their times from `time.Now` or a `time.Ticker`. Call
`Tick` about once a second. It must run much more often than 1/4 of the SA
lifetime, so that a rekey can reach the sender before the SA that it replaces
expires.

Limits of the key erasure:

- Only the master key bytes become zero.
- The AES key schedules of the KDF and of each SA AEAD are freed without
  zeros.
- SA keys have copies in Requests, in the buffers of the caller and the
  transport, in the transmit SAs of the sender, and in a key store. These
  copies stay until the code that holds them drops them.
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
