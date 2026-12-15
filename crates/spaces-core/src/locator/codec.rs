use super::{
    Action, Connection, Context, Destination, Encoded, Error, Format, Locator, Result, Trust,
    MAX_INPUT,
};
use crate::wire::{bytes, text};
use data_encoding::BASE64URL_NOPAD;
use mousse_net_core::cbor::{
    encode, FieldError, Fields,
    Value::{self, Map, Uint},
};

const VERSION: u64 = 2;

impl From<FieldError> for Error {
    fn from(_: FieldError) -> Self {
        Self::Invalid
    }
}

impl Action {
    fn prefix(self, format: Format) -> &'static str {
        match (self, format) {
            (Self::Setup, Format::AppUri) => "mousse://spaces/connect#msc2_",
            (Self::Setup, Format::Paste) => "msc2_",
            (Self::Join, Format::AppUri) => "mousse://spaces/join#msj2_",
            (Self::Join, Format::Paste) => "msj2_",
            (Self::AddDevice, Format::AppUri) => "mousse://spaces/device#msd2_",
            (Self::AddDevice, Format::Paste) => "msd2_",
        }
    }

    fn purpose(self) -> &'static str {
        match self {
            Self::Setup => "creator",
            Self::Join => "join",
            Self::AddDevice => "addDevice",
        }
    }
}

fn version(fields: &mut Fields) -> Result<()> {
    if fields.uint(1)? != VERSION {
        return Err(Error::Version);
    }
    Ok(())
}

impl Connection {
    fn value(&self, action: Action) -> Value {
        let mut fields = vec![
            (1, Uint(VERSION)),
            (2, text(&self.origin.https())),
            (3, bytes(&self.fingerprint)),
        ];
        match &self.trust {
            Trust::Ca => fields.push((4, text("ca"))),
            Trust::Pinned(pin) => fields.extend([(4, text("spki")), (5, bytes(pin))]),
        }
        fields.push((6, text(action.purpose())));
        Map(fields)
    }

    fn decode(mut fields: Fields, action: Action) -> Result<Self> {
        version(&mut fields)?;
        if fields.text(6)? != action.purpose() {
            return Err(Error::Invalid);
        }
        let trust = match fields.text(4)?.as_str() {
            "ca" => Trust::Ca,
            "spki" => Trust::Pinned(fields.fixed(5)?),
            _ => return Err(Error::Invalid),
        };
        let origin = fields.text(2)?.parse()?;
        let fingerprint = fields.fixed(3)?;
        fields.finish()?;
        Ok(Self {
            origin,
            fingerprint,
            trust,
        })
    }
}

impl Locator {
    fn value(&self) -> Value {
        match self {
            Self::Setup(c) => c.value(Action::Setup),
            Self::Join {
                destination,
                group,
                invite,
                expires,
            } => {
                let kind = match destination {
                    Destination::Standalone(_) => "standalone",
                    Destination::Managed => "managed",
                };
                let mut fields = vec![
                    (1, Uint(VERSION)),
                    (2, text(kind)),
                    (3, bytes(group)),
                    (4, bytes(invite)),
                    (5, Uint(*expires)),
                ];
                if let Destination::Standalone(c) = destination {
                    fields.push((6, c.value(Action::Join)));
                }
                Map(fields)
            }
            Self::AddDevice {
                connection,
                group,
                request,
                expires,
            } => Map(vec![
                (1, connection.value(Action::AddDevice)),
                (2, bytes(group)),
                (3, bytes(request)),
                (4, Uint(*expires)),
            ]),
        }
    }

    fn decode(action: Action, mut fields: Fields) -> Result<Self> {
        let locator = match action {
            Action::Setup => return Ok(Self::Setup(Connection::decode(fields, action)?)),
            Action::Join => {
                version(&mut fields)?;
                let destination = match fields.text(2)?.as_str() {
                    "managed" => Destination::Managed,
                    "standalone" => Destination::Standalone(Connection::decode(
                        Fields::from_value(fields.required(6)?)?,
                        action,
                    )?),
                    _ => return Err(Error::Invalid),
                };
                Self::Join {
                    destination,
                    group: fields.fixed(3)?,
                    invite: fields.fixed(4)?,
                    expires: fields.uint(5)?,
                }
            }
            Action::AddDevice => Self::AddDevice {
                connection: Connection::decode(Fields::from_value(fields.required(1)?)?, action)?,
                group: fields.fixed(2)?,
                request: fields.fixed(3)?,
                expires: fields.uint(4)?,
            },
        };
        fields.finish()?;
        Ok(locator)
    }

    pub fn encode(&self, format: Format, now: u64, context: Context) -> Result<Encoded> {
        self.validate(now, context)?;
        let mut output = self.action().prefix(format).to_owned();
        BASE64URL_NOPAD.encode_append(&encode(&self.value()), &mut output);
        if output.len() > MAX_INPUT {
            return Err(Error::Invalid);
        }
        Ok(Encoded(output))
    }

    /// The prefix and path are literal. Do not URL-decode, trim or follow links.
    pub fn parse(input: &str, now: u64, context: Context) -> Result<Self> {
        if input.len() > MAX_INPUT {
            return Err(Error::Invalid);
        }
        for action in [Action::Setup, Action::Join, Action::AddDevice] {
            for format in [Format::AppUri, Format::Paste] {
                if let Some(body) = input.strip_prefix(action.prefix(format)) {
                    let raw = BASE64URL_NOPAD
                        .decode(body.as_bytes())
                        .map_err(|_| Error::Invalid)?;
                    let locator = Self::decode(action, Fields::decode(&raw)?)?;
                    locator.validate(now, context)?;
                    return Ok(locator);
                }
            }
        }
        Err(Error::Invalid)
    }
}
