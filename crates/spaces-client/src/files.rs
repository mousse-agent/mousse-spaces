//! Files in Group channel messages (`files-v1`): upload, send with a signed
//! file record, and read back. Only when the server echoed `files-v1`;
//! else each call answers `update_required` and sends nothing.
use crate::{random, Client, Draft, Error, InFlight, Result};
use spaces_core::{
    wire::{
        bytes, count,
        files::{File, MessageFiles, CHUNK},
        flag, pack, Fields, Hash, Message, SpaceSigner,
        Value::*,
    },
    Id,
};

/// Where an upload stands on the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Upload {
    pub id: Id,
    /// Bytes stored so far: the next part starts here.
    pub offset: u64,
    pub complete: bool,
}

/// Bytes of one file of one message, from `offset`. The caller checks the
/// whole file's SHA-256 once it has every byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileBytes {
    pub offset: u64,
    pub size: u64,
    pub sha256: Hash,
    pub data: Vec<u8>,
    pub more: bool,
}

fn upload(mut f: Fields, size: Option<u64>) -> Result<Upload> {
    let up = Upload {
        id: f.fixed(1)?,
        offset: count(&mut f, 2)?,
        complete: flag(&mut f, 3)?,
    };
    f.finish()?;
    if size.is_some_and(|size| up.offset > size || up.complete != (up.offset == size)) {
        return Err(Error::Invalid);
    }
    Ok(up)
}

/// One `file.read`, checked against the request.
pub(crate) fn read_request(channel: Id, message: Id, index: u64, offset: u64) -> Vec<u8> {
    pack(vec![
        (1, bytes(&channel)),
        (2, bytes(&message)),
        (3, Uint(index)),
        (4, Uint(offset)),
    ])
}

/// The answer to a [`read_request`] from `offset`.
pub(crate) fn read_answer(mut f: Fields, offset: u64) -> Result<FileBytes> {
    let out = FileBytes {
        offset: count(&mut f, 1)?,
        size: count(&mut f, 2)?,
        sha256: f.fixed(3)?,
        data: f.bytes(4)?,
        more: flag(&mut f, 5)?,
    };
    f.finish()?;
    let end = out.offset.checked_add(out.data.len() as u64);
    if out.offset != offset
        || out.data.len() > CHUNK
        || end.is_none_or(|end| end > out.size || out.more != (end < out.size))
        || (out.more && out.data.is_empty())
    {
        return Err(Error::Invalid);
    }
    Ok(out)
}

/// A history or mention row's file record, checked against its message.
pub(crate) fn verified_files(signed: &[u8], raw: Option<Vec<u8>>) -> Result<Option<MessageFiles>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let (message, digest) = Message::verify(signed)?;
    Ok(Some(MessageFiles::verify(&raw, &message, digest)?))
}

impl<K: SpaceSigner + ?Sized> Client<'_, K> {
    /// Whether this Group's server keeps files (`files-v1`).
    pub fn supports_files(&self) -> bool {
        self.transport.server_files
    }

    /// Whether a send may name the revision it commits at: the server
    /// echoed `guarded-send-v1`.
    pub fn guarded(&self) -> bool {
        self.transport.server_guarded
    }

    fn files_ready(&self) -> Result<()> {
        if self.transport.server_files {
            Ok(())
        } else {
            Err(Error::UpdateRequired)
        }
    }

    /// Start or resume one file. The same channel, hash and size from this
    /// member answer the same upload and the bytes already stored.
    pub async fn file_begin(
        &mut self,
        channel: Id,
        name: &str,
        r#type: &str,
        size: u64,
        sha256: Hash,
    ) -> Result<Upload> {
        self.files_ready()?;
        let body = pack(vec![
            (1, bytes(&channel)),
            (2, Text(name.into())),
            (3, Text(r#type.into())),
            (4, Uint(size)),
            (5, bytes(&sha256)),
        ]);
        let f = self.ask("file.begin", body).await?;
        upload(f, Some(size))
    }

    /// The next bytes of an upload, at most [`CHUNK`], starting where the
    /// stored bytes end.
    pub async fn file_part(&mut self, upload_id: Id, offset: u64, data: &[u8]) -> Result<Upload> {
        self.files_ready()?;
        if data.is_empty() || data.len() > CHUNK {
            return Err(Error::Invalid);
        }
        let body = pack(vec![
            (1, bytes(&upload_id)),
            (2, Uint(offset)),
            (3, bytes(data)),
        ]);
        let f = self.ask("file.part", body).await?;
        let up = upload(f, None)?;
        if up.id != upload_id || up.offset < offset {
            return Err(Error::Invalid);
        }
        Ok(up)
    }

    /// Bytes of file `index` of a message, from `offset`.
    pub async fn file_read(
        &mut self,
        channel: Id,
        message: Id,
        index: u64,
        offset: u64,
    ) -> Result<FileBytes> {
        self.files_ready()?;
        let body = read_request(channel, message, index, offset);
        read_answer(self.ask("file.read", body).await?, offset)
    }

    /// Test only: one request of any kind on this session, as built, with
    /// none of this client's checks. Lets server tests send what a correct
    /// client never would.
    #[doc(hidden)]
    pub async fn raw_exchange_for_tests(&mut self, kind: &str, body: Vec<u8>) -> Result<Fields> {
        self.ask(kind, body).await
    }

    /// The signed file record for a prepared message. Any number of files;
    /// only a record too large for one frame is `limit`.
    pub fn sign_files(&self, draft: &Draft, files: Vec<File>, fallback: bool) -> Result<Vec<u8>> {
        let record = MessageFiles::for_message(&draft.signed, files, fallback)?;
        if !record.fits() {
            return Err(Error::Limit);
        }
        Ok(record.signed_with(self.device)?)
    }

    /// [`Client::transmit`] with files: the signed record and the upload IDs
    /// in record order. Retry after a lost reply with the same draft, record
    /// and uploads; the server answers the first receipt.
    pub async fn transmit_files(
        &mut self,
        draft: &Draft,
        record: &[u8],
        uploads: &[Id],
    ) -> Result<InFlight<'_>> {
        self.transmit_files_guarded(draft, record, uploads, None)
            .await
    }

    /// [`Self::transmit_files`] at the `expected` revision only, as
    /// [`Client::transmit_guarded`].
    pub async fn transmit_files_guarded(
        &mut self,
        draft: &Draft,
        record: &[u8],
        uploads: &[Id],
        expected: Option<u64>,
    ) -> Result<InFlight<'_>> {
        self.files_ready()?;
        self.check_draft(draft)?;
        let (message, digest) = Message::verify(&draft.signed)?;
        let files = MessageFiles::verify(record, &message, digest)?;
        if files.files.len() != uploads.len() {
            return Err(Error::Invalid);
        }
        let mut body = vec![(1, bytes(&draft.signed))];
        if let Some(raw) = draft.annotation() {
            body.push((2, bytes(raw)));
        }
        body.push((3, bytes(record)));
        body.push((4, Array(uploads.iter().map(|id| bytes(id)).collect())));
        // The mentions extension rides along as on any send (Stage W).
        if let Some(raw) = draft.extension() {
            body.push((5, bytes(raw)));
        }
        if let Some(rev) = expected {
            body.push((8, Uint(rev)));
        }
        let body = pack(body);
        crate::check_send_frame(self.group, &body, true)?;
        let request = random()?;
        let transport = self.ready().await?;
        crate::check_unbounded(transport, draft)?;
        crate::check_guarded(transport, expected)?;
        transport.write("send", request, body).await?;
        Ok(InFlight {
            transport: &mut self.transport,
            request,
            id: draft.id(),
        })
    }
}

#[cfg(test)]
mod tests {
    use spaces_core::wire::{self, bytes, pack};

    /// A send with its file record may pass `SEND` only on a `files-v1`
    /// connection, and never `FRAME`; a plain send keeps `SEND`.
    #[test]
    fn only_a_send_with_files_takes_the_wider_bound() {
        let group = [1; 16];
        let body = |n: usize| pack(vec![(1, bytes(&vec![0; n]))]);
        let over_send = body(wire::SEND);
        assert!(crate::check_send_frame(group, &over_send, false).is_err());
        assert!(crate::check_send_frame(group, &over_send, true).is_ok());
        let over_frame = body(wire::FRAME);
        assert!(matches!(
            crate::check_send_frame(group, &over_frame, true),
            Err(crate::Error::Limit)
        ));
    }
}
