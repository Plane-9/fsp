# fsp

The file system providers of the Plane 9 Operating System.

- `crates/fsp`: the types and the `FileSystemProvider` trait.
- `crates/fsproto`: the messages between the kernel and a provider served from user space.
- `crates/fsp-server`: serving a provider from user space. The `std` feature adds safe wrappers
  for `DEFFSP` and the calls around it, for programs built for Plane 9.

## Serving a provider
Implement `Server`, then:

```rust,ignore
use fsp_server::{serve, sys};

sys::mount(c"/etc/example", c"example")?;
let mut provider = sys::Provider::define(c"example")?;
serve(&mut provider, &mut server)?;
```

A request that cannot be answered yet, such as a read with no data, is kept by returning
`None` from `Server::defer`, and answered later with `answer`. Drop it in `Server::cancel`.

## Test
```sh
cargo test
```
