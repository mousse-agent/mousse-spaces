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

    /// Upload the body and send the long message. Only on a connection whose
    /// server echoed `parts-v1`; else `update_required` before anything is
    /// sent, and the draft stays for later. A retry with the same draft
    /// answers the first receipt.
    pub async fn transmit_long(&mut self, long: &LongDraft) -> Result<InFlight<'_>> {
        self.transmit_long_guarded(long, None).await
    }

    /// [`Self::transmit_long`] at the `expected` revision only, as
    /// [`Client::transmit_guarded`]. `Unsupported` before the body is
    /// uploaded where the server did not echo `guarded-send-v1`.
    pub async fn transmit_long_guarded(
        &mut self,
        long: &LongDraft,
        expected: Option<u64>,
    ) -> Result<InFlight<'_>> {
        if !self.supports_parts() {
            return Err(Error::UpdateRequired);
        }
        crate::check_guarded(&self.transport, expected)?;
        self.check_draft(&long.draft)?;
        let bytes_ = long.body.as_bytes();
        let sha: [u8; 32] = Sha256::digest(bytes_).into();
        let channel = long.draft.message.channel;
        let mut up = self
            .file_begin(
                channel,
                "message.txt",
                "text/plain",
                bytes_.len() as u64,
                sha,
            )
            .await?;
        while !up.complete {
            let start = usize::try_from(up.offset).map_err(|_| Error::Invalid)?;
            let end = bytes_.len().min(start + CHUNK);
            up = self
                .file_part(up.id, up.offset, &bytes_[start..end])
                .await?;
        }
        let mut body = vec![(1, bytes(&long.draft.signed))];
        if let Some(raw) = long.draft.annotation() {
            body.push((2, bytes(raw)));
        }
        if let Some(raw) = long.draft.extension() {
            body.push((5, bytes(raw)));
        }
        body.push((6, bytes(&long.record)));
        body.push((7, bytes(&up.id)));
        if let Some(rev) = expected {
            body.push((8, Uint(rev)));
        }
        let body = pack(body);
        crate::check_send_frame(self.group, &body, true)?;
        let request = random()?;
        let transport = self.ready().await?;
        crate::check_unbounded(transport, &long.draft)?;
        crate::check_guarded(transport, expected)?;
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
    let channel = row.message.channel;
    let mut out = Vec::new();
    loop {
        let req = pack(vec![
            (1, bytes(&channel)),
            (2, bytes(&row.message.id)),
            (3, Uint(out.len() as u64)),
        ]);
        let mut f = t.exchange("body.read", req, "ok").await?;
        let offset = count(&mut f, 1)?;
        let length = count(&mut f, 2)?;
        let _sha: [u8; 32] = f.fixed(3)?;
        let data = f.bytes(4)?;
        let more = count(&mut f, 5)? == 1;
        f.finish()?;
        if offset != out.len() as u64 || length != record.length || data.len() > CHUNK {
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
    Ok(record.check(&row.message.text, &out)?)
}

/// Whether `text` needs the long path: longer than one message holds.
pub fn is_long(text: &str) -> bool {
    text.len() > MESSAGE
}
