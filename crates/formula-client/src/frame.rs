//! Frames: four bytes of length (big endian), then the body.

use std::io::{Error, ErrorKind};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Largest body either side sends or accepts: [`crate::MAX_INPUT`] and [`crate::MAX_FORMULAS`]
/// formulas at their longest, with room.
pub const MAX_FRAME: usize = 192 * 1024;

fn length(n: usize) -> Result<u32, Error> {
    match u32::try_from(n) {
        Ok(len) if n <= MAX_FRAME => Ok(len),
        _ => Err(Error::new(ErrorKind::InvalidData, "a frame over the bound")),
    }
}

pub async fn write_frame(w: &mut (impl AsyncWrite + Unpin), body: &[u8]) -> Result<(), Error> {
    let len = length(body.len())?;
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(body);
    w.write_all(&frame).await?;
    w.flush().await
}

/// The next body. Its length is checked before anything of it is read or allocated; a frame cut
/// short is an error, as is the end of the input.
pub async fn read_frame(r: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>, Error> {
    let mut len = [0; 4];
    r.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    length(len)?;
    let mut body = vec![0; len];
    r.read_exact(&mut body).await?;
    Ok(body)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_frame_of_the_formula_protocol_known_answer() {
        let mut out = Vec::new();
        write_frame(&mut out, b"{}").await.unwrap();
        assert_eq!(out, b"\x00\x00\x00\x02{}");
        assert_eq!(read_frame(&mut out.as_slice()).await.unwrap(), b"{}");
    }

    #[tokio::test]
    async fn a_formula_frame_over_the_bound_is_refused_before_its_body() {
        let mut out = Vec::new();
        let most = vec![b' '; MAX_FRAME];
        write_frame(&mut out, &most).await.unwrap();
        assert_eq!(read_frame(&mut out.as_slice()).await.unwrap(), most);

        // No body follows: the refusal comes from the length alone.
        for len in [MAX_FRAME as u32 + 1, u32::MAX] {
            let e = read_frame(&mut &len.to_be_bytes()[..]).await.unwrap_err();
            assert_eq!(e.kind(), ErrorKind::InvalidData);
        }
        out.clear();
        let more = vec![b' '; MAX_FRAME + 1];
        assert!(write_frame(&mut out, &more).await.is_err());
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn a_formula_frame_cut_short_is_an_error() {
        for cut in [&b""[..], b"\x00\x00", b"\x00\x00\x00\x05{}"] {
            let e = read_frame(&mut &cut[..]).await.unwrap_err();
            assert_eq!(e.kind(), ErrorKind::UnexpectedEof);
        }
    }
}
