//! Long message bodies (`parts-v1`, Stage L, #208; `docs/groups-wire-caps.md`
//! section 6). A text over [`MESSAGE`] goes as its canonical lead-in, a signed
//! body record, and the body's bytes as one files upload. Readers get the
//! record with the row and read the bytes with `body.read`.
use crate::{random, Client, Draft, Error, InFlight, Outline, Result};
use sha2::{Digest, Sha256};
use spaces_core::{
    wire::{
        body::{lead_in, Body},
        bytes, count,
        files::CHUNK,
        pack, Message, SpaceSigner,
        Value::*,
        MESSAGE,
    },
    Id,
};

/// A prepared long message: the lead-in draft, its signed body record and
/// the whole body. Keep it to retry with the same records.
pub struct LongDraft {
    pub draft: Draft,
    record: Vec<u8>,
    body: String,
}

impl LongDraft {
    pub fn id(&self) -> Id {
        self.draft.id()
    }
    /// The signed body record.
    pub fn record(&self) -> &[u8] {
        &self.record
    }
}

/// A row's body record, verified against its lead-in message.
pub(crate) fn verified_body(signed: &[u8], record: Option<Vec<u8>>) -> Result<Option<Box<Body>>> {
    let Some(raw) = record else {
        return Ok(None);
    };
    let (message, digest) = Message::verify(signed)?;
    Ok(Some(Box::new(Body::verify(&raw, &message, digest)?)))
}

impl<K: SpaceSigner + ?Sized> Client<'_, K> {
    /// Whether this connection's server takes and serves long bodies: it
    /// echoed `parts-v1` and, since their bytes are uploads, `files-v1`.
    pub fn supports_parts(&self) -> bool {
        self.transport.server_parts && self.transport.server_files
    }

    /// Prepare a message whose text is longer than one message holds. A
    /// shorter text is refused: send it as an ordinary message.
    pub fn prepare_long(
        &self,
        id: Id,
        created: u64,
        channel: Id,
        text: &str,
        mentions: Vec<Id>,
    ) -> Result<LongDraft> {
        let lead = lead_in(text).ok_or(Error::Invalid)?;
        let draft = self.prepare_as(id, created, channel, &lead, mentions)?;
        let record = Body::for_message(&draft.signed, text)?.signed_with(self.device)?;
        Ok(LongDraft {
            draft,
            record,
            body: text.to_owned(),
        })
    }

    /// The same long message again, from its [`Outline`] (the lead-in
    /// draft's) and the whole text this retry brings along: the same lead-in
    /// and body record content, so the server answers the first receipt.
    pub fn rebuild_long(&self, outline: Outline, channel: Id, text: &str) -> Result<LongDraft> {
        let lead = lead_in(text).ok_or(Error::Invalid)?;
        let draft = self.rebuild_draft(outline, channel, &lead)?;
        let record = Body::for_message(&draft.signed, text)?.signed_with(self.device)?;
        Ok(LongDraft {
            draft,
            record,
            body: text.to_owned(),
        })
    }

    /// Upload words that don't fit a message.
    pub(crate) async fn upload_text(&mut self, channel: Id, text: &str) -> Result<Id> {
        let bytes = text.as_bytes();
        let (size, sha) = (bytes.len() as u64, Sha256::digest(bytes).into());
        let mut up = self
            .file_begin(channel, "message.txt", "text/plain", size, sha)
            .await?;
        while !up.complete {
            let start = usize::try_from(up.offset).map_err(|_| Error::Invalid)?;
            let end = bytes.len().min(start + CHUNK);
            up = self.file_part(up.id, up.offset, &bytes[start..end]).await?;
        }
        Ok(up.id)
    }

    /// Upload the body and send the long message. Only on a connection whose
    /// server echoed `parts-v1`; else `update_required` before anything is
    /// sent, and the draft stays for later. A retry with the same draft
    /// answers the first receipt.
    pub async fn transmit_long(&mut self, long: &LongDraft) -> Result<InFlight<'_>> {
        if !self.supports_parts() {
            return Err(Error::UpdateRequired);
        }
        self.check_draft(&long.draft)?;
        let upload = self
            .upload_text(long.draft.message.channel, &long.body)
            .await?;
        let mut body = long.draft.send_fields();
        body.push((6, bytes(&long.record)));
        body.push((7, bytes(&upload)));
        let body = pack(body);
        crate::check_send_frame(self.group, &body, true)?;
        let request = random()?;
        let transport = self.ready().await?;
        crate::check_unbounded(transport, &long.draft)?;
        transport.write("send", request, body).await?;
        Ok(InFlight {
            transport: &mut self.transport,
            request,
            id: long.id(),
        })
    }

    /// The whole long body of a row that has one, read page by page and
    /// checked against its record and lead-in.
    pub async fn long_text(&mut self, row: &crate::Row) -> Result<String> {
        if row.body.is_some() && !self.supports_parts() {
            return Err(Error::UpdateRequired);
        }
        read_long(self.ready().await?, row).await
    }
}

/// Read a row's long body with `body.read`, page by page, and check it.
pub(crate) async fn read_long(
    t: &mut crate::transport::Transport,
    row: &crate::Row,
) -> Result<String> {
    let record = row.body.as_deref().ok_or(Error::Invalid)?;
    let (channel, message) = (row.message.channel, row.message.id);
    let text = read_whole(t, channel, message, record.length, record.sha256).await?;
    Ok(record.check(&row.message.text, text.as_bytes())?)
}

/// The long words of a message, if they are the ones that were signed.
pub(crate) async fn read_whole(
    t: &mut crate::transport::Transport,
    channel: Id,
    message: Id,
    length: u64,
    sha256: [u8; 32],
) -> Result<String> {
    let mut out = Vec::new();
    loop {
        let req = pack(vec![
            (1, bytes(&channel)),
            (2, bytes(&message)),
            (3, Uint(out.len() as u64)),
        ]);
        let mut f = t.exchange("body.read", req, "ok").await?;
        let offset = count(&mut f, 1)?;
        let whole = count(&mut f, 2)?;
        let _sha: [u8; 32] = f.fixed(3)?;
        let data = f.bytes(4)?;
        let more = count(&mut f, 5)? == 1;
        f.finish()?;
        if offset != out.len() as u64 || whole != length || data.len() > CHUNK {
            return Err(Error::Invalid);
        }
        if data.is_empty() && more {
            return Err(Error::Invalid);
        }
        out.extend_from_slice(&data);
        if !more {
            break;
        }
    }
    if out.len() as u64 != length || <[u8; 32]>::from(Sha256::digest(&out)) != sha256 {
        return Err(Error::Invalid);
    }
    String::from_utf8(out).map_err(|_| Error::Invalid)
}

/// Whether `text` needs the long path: longer than one message holds.
pub fn is_long(text: &str) -> bool {
    text.len() > MESSAGE
}
