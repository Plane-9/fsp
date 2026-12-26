// SPDX-License-Identifier: MPL-2.0

//! Serving a provider type from user space.

#![no_std]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "std")]
pub mod sys;

use alloc::{vec, vec::Vec};

pub use fsp::{
    AttachSpec, DirEntry, FileSystemError, Metadata, NodeData, NodeId, NodeKind, Owner, POLL_IN,
    POLL_OUT, Permissions, PermissionsBits, StatChanges,
};
use fsproto::{Answer, MAX_DATA, Reply};
pub use fsproto::{MAX_MESSAGE, Op, Request};

pub type Result<T> = core::result::Result<T, FileSystemError>;

/// The server's end of a provider type.
pub trait Channel {
    type Error;

    /// Waits for the next request and returns its length.
    fn receive(&mut self, buf: &mut [u8]) -> core::result::Result<usize, Self::Error>;

    /// Sends a whole reply.
    fn send(&mut self, reply: &[u8]) -> core::result::Result<(), Self::Error>;
}

pub trait Server {
    fn attach(&mut self, args: &str) -> Result<u64>;
    fn root(&mut self, instance: u64) -> Result<NodeId>;
    fn walk(&mut self, instance: u64, node: NodeId, name: &str) -> Result<NodeId>;
    fn stat(&mut self, instance: u64, node: NodeId) -> Result<Metadata>;
    fn read(&mut self, instance: u64, node: NodeId, offset: u64, count: usize) -> Result<Vec<u8>>;
    fn read_dir(
        &mut self,
        instance: u64,
        node: NodeId,
        cursor: u64,
        out: &mut Vec<DirEntry>,
    ) -> Result<Option<u64>>;

    fn write(
        &mut self,
        _instance: u64,
        _node: NodeId,
        _offset: u64,
        _data: &[u8],
    ) -> Result<usize> {
        Err(FileSystemError::Unsupported)
    }
    fn create(
        &mut self,
        _instance: u64,
        _parent: NodeId,
        _name: &str,
        _data: NodeData,
        _perms: Permissions,
        _owner: Owner,
    ) -> Result<NodeId> {
        Err(FileSystemError::Unsupported)
    }
    fn remove(&mut self, _instance: u64, _parent: NodeId, _name: &str) -> Result<()> {
        Err(FileSystemError::Unsupported)
    }
    fn set_stat(&mut self, _instance: u64, _node: NodeId, _changes: &StatChanges) -> Result<()> {
        Err(FileSystemError::Unsupported)
    }
    fn rename(
        &mut self,
        _instance: u64,
        _old_parent: NodeId,
        _old_name: &str,
        _new_parent: NodeId,
        _new_name: &str,
    ) -> Result<()> {
        Err(FileSystemError::Unsupported)
    }
    fn detach(&mut self, _instance: u64) -> Result<()> {
        Ok(())
    }
    /// Returns the node the opened file then uses; see `FileSystemProvider::open`.
    /// `owner` is who opens it. The kernel has already checked the permissions of `node`.
    fn open(&mut self, _instance: u64, node: NodeId, _flags: u32, _owner: Owner) -> Result<NodeId> {
        Ok(node)
    }
    /// Called with the node `open` returned, once its last descriptor is closed.
    fn close(&mut self, _instance: u64, _node: NodeId) {}
    /// Returns `request` to have it answered now,
    /// or keeps it and returns `None` to [`answer`] it later.
    fn defer(&mut self, request: Request) -> Option<Request> {
        Some(request)
    }
    /// Called when the caller of request `id` gave up. It may already have been answered.
    fn cancel(&mut self, _instance: u64, _id: u64) {}
    /// Returns which of `POLL_IN` and `POLL_OUT` would not block on `node`.
    fn poll(&mut self, _instance: u64, _node: NodeId) -> Result<u32> {
        Ok(POLL_IN | POLL_OUT)
    }
}

/// Answers requests until the channel fails.
pub fn serve<C: Channel, S: Server>(
    channel: &mut C,
    server: &mut S,
) -> core::result::Result<(), C::Error> {
    let mut buf = vec![0u8; MAX_MESSAGE];
    loop {
        serve_one(channel, server, &mut buf)?;
    }
}

/// Answers the next request, waiting for it.
///
/// `buf` must hold `MAX_MESSAGE` bytes.
/// A request that cannot be decoded is dropped.
pub fn serve_one<C: Channel, S: Server>(
    channel: &mut C,
    server: &mut S,
    buf: &mut [u8],
) -> core::result::Result<(), C::Error> {
    let n = channel.receive(buf)?;
    let Ok(request) = Request::decode(&buf[..n]) else {
        return Ok(());
    };
    match request.op {
        Op::Close { node } => {
            server.close(request.instance, node);
            return Ok(());
        }
        Op::Cancel { id } => {
            server.cancel(request.instance, id);
            return Ok(());
        }
        _ => {}
    }
    match server.defer(request) {
        Some(request) => answer(channel, server, request),
        None => Ok(()),
    }
}

/// Handles a request that [`Server::defer`] kept and sends its reply.
/// Never pass `Close` or `Cancel`.
pub fn answer<C: Channel, S: Server>(
    channel: &mut C,
    server: &mut S,
    request: Request,
) -> core::result::Result<(), C::Error> {
    let reply = Reply {
        id: request.id,
        kind: request.op.kind(),
        result: handle(server, request.instance, request.op),
    };
    channel.send(&reply.encode())
}

fn handle<S: Server>(server: &mut S, instance: u64, op: Op) -> Result<Answer> {
    Ok(match op {
        Op::Attach { args } => Answer::Instance(server.attach(&args)?),
        Op::Root => Answer::Node(server.root(instance)?),
        Op::Walk { node, name } => Answer::Node(server.walk(instance, node, &name)?),
        Op::Stat { node } => Answer::Stat(server.stat(instance, node)?),
        Op::Read {
            node,
            offset,
            count,
        } => {
            let count = (count as usize).min(MAX_DATA);
            let mut data = server.read(instance, node, offset, count)?;
            data.truncate(count);
            Answer::Data(data)
        }
        Op::ReadDir { node, cursor } => {
            let mut entries = Vec::new();
            let next = server.read_dir(instance, node, cursor, &mut entries)?;
            Answer::Entries { entries, next }
        }
        Op::Write { node, offset, data } => {
            Answer::Written(server.write(instance, node, offset, &data)? as u32)
        }
        Op::Create {
            parent,
            name,
            data,
            perms,
            owner,
        } => Answer::Node(server.create(instance, parent, &name, data, perms, owner)?),
        Op::Remove { parent, name } => {
            server.remove(instance, parent, &name)?;
            Answer::Done
        }
        Op::SetStat { node, changes } => {
            server.set_stat(instance, node, &changes)?;
            Answer::Done
        }
        Op::Rename {
            old_parent,
            old_name,
            new_parent,
            new_name,
        } => {
            server.rename(instance, old_parent, &old_name, new_parent, &new_name)?;
            Answer::Done
        }
        Op::Detach => {
            server.detach(instance)?;
            Answer::Done
        }
        Op::Poll { node } => Answer::Events(server.poll(instance, node)?),
        Op::Open { node, flags, owner } => Answer::Node(server.open(instance, node, flags, owner)?),
        Op::Close { .. } | Op::Cancel { .. } => unreachable!("they get no reply"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Once {
        request: Vec<u8>,
        reply: Vec<u8>,
    }

    impl Channel for Once {
        type Error = ();

        fn receive(&mut self, buf: &mut [u8]) -> core::result::Result<usize, ()> {
            buf[..self.request.len()].copy_from_slice(&self.request);
            Ok(self.request.len())
        }

        fn send(&mut self, reply: &[u8]) -> core::result::Result<(), ()> {
            self.reply = reply.to_vec();
            Ok(())
        }
    }

    struct Empty;

    impl Server for Empty {
        fn attach(&mut self, _: &str) -> Result<u64> {
            Ok(7)
        }
        fn root(&mut self, instance: u64) -> Result<NodeId> {
            Ok(NodeId(instance))
        }
        fn walk(&mut self, _: u64, _: NodeId, _: &str) -> Result<NodeId> {
            Err(FileSystemError::NotFound)
        }
        fn stat(&mut self, _: u64, _: NodeId) -> Result<Metadata> {
            Err(FileSystemError::Unsupported)
        }
        fn read(&mut self, _: u64, _: NodeId, _: u64, _: usize) -> Result<Vec<u8>> {
            Err(FileSystemError::IsADirectory)
        }
        fn read_dir(
            &mut self,
            _: u64,
            _: NodeId,
            _: u64,
            _: &mut Vec<DirEntry>,
        ) -> Result<Option<u64>> {
            Ok(None)
        }
    }

    fn ask(op: Op) -> Reply {
        let request = Request {
            id: 3,
            instance: 7,
            op,
        };
        let mut channel = Once {
            request: request.encode(),
            reply: Vec::new(),
        };
        serve_one(&mut channel, &mut Empty, &mut [0; 256]).unwrap();
        Reply::decode(&channel.reply).unwrap()
    }

    #[test]
    fn answers_with_what_the_server_returns() {
        let reply = ask(Op::Root);
        assert_eq!(reply.id, 3);
        assert_eq!(reply.result, Ok(Answer::Node(NodeId(7))));
    }

    #[test]
    fn open_is_replied_and_close_and_cancel_are_not() {
        let open = ask(Op::Open {
            node: NodeId(7),
            flags: 1,
            owner: Owner::default(),
        });
        assert_eq!(open.result, Ok(Answer::Node(NodeId(7))));
        for op in [Op::Close { node: NodeId(7) }, Op::Cancel { id: 2 }] {
            let request = Request {
                id: 4,
                instance: 7,
                op,
            };
            let mut channel = Once {
                request: request.encode(),
                reply: Vec::new(),
            };
            serve_one(&mut channel, &mut Empty, &mut [0; 256]).unwrap();
            assert!(channel.reply.is_empty());
        }
    }

    #[derive(Default)]
    struct Later(Vec<Request>);

    impl Server for Later {
        fn attach(&mut self, _: &str) -> Result<u64> {
            Ok(7)
        }
        fn root(&mut self, instance: u64) -> Result<NodeId> {
            Ok(NodeId(instance))
        }
        fn walk(&mut self, _: u64, _: NodeId, _: &str) -> Result<NodeId> {
            Err(FileSystemError::NotFound)
        }
        fn stat(&mut self, _: u64, _: NodeId) -> Result<Metadata> {
            Err(FileSystemError::Unsupported)
        }
        fn read(&mut self, _: u64, _: NodeId, _: u64, _: usize) -> Result<Vec<u8>> {
            Ok(vec![1])
        }
        fn read_dir(
            &mut self,
            _: u64,
            _: NodeId,
            _: u64,
            _: &mut Vec<DirEntry>,
        ) -> Result<Option<u64>> {
            Ok(None)
        }
        fn defer(&mut self, request: Request) -> Option<Request> {
            self.0.push(request);
            None
        }
        fn cancel(&mut self, _: u64, id: u64) {
            self.0.retain(|request| request.id != id);
        }
    }

    fn send(server: &mut Later, id: u64, op: Op) -> Once {
        let request = Request {
            id,
            instance: 7,
            op,
        };
        let mut channel = Once {
            request: request.encode(),
            reply: Vec::new(),
        };
        serve_one(&mut channel, server, &mut [0; 256]).unwrap();
        channel
    }

    #[test]
    fn a_deferred_request_is_replied_when_answered() {
        let mut server = Later::default();
        let read = Op::Read {
            node: NodeId(7),
            offset: 0,
            count: 8,
        };
        let mut channel = send(&mut server, 3, read);
        assert!(channel.reply.is_empty());

        let request = server.0.pop().unwrap();
        answer(&mut channel, &mut server, request).unwrap();
        let reply = Reply::decode(&channel.reply).unwrap();
        assert_eq!(reply.id, 3);
        assert_eq!(reply.result, Ok(Answer::Data(vec![1])));
    }

    #[test]
    fn cancel_drops_a_deferred_request() {
        let mut server = Later::default();
        send(&mut server, 3, Op::Root);
        send(&mut server, 4, Op::Root);
        send(&mut server, 5, Op::Cancel { id: 3 });
        assert_eq!(server.0.len(), 1);
        assert_eq!(server.0[0].id, 4);
    }

    #[test]
    fn errors_and_unimplemented_calls_are_replied() {
        let walk = ask(Op::Walk {
            node: NodeId(7),
            name: "x".into(),
        });
        assert_eq!(walk.result, Err(FileSystemError::NotFound));
        let remove = ask(Op::Remove {
            parent: NodeId(7),
            name: "x".into(),
        });
        assert_eq!(remove.result, Err(FileSystemError::Unsupported));
    }
}
