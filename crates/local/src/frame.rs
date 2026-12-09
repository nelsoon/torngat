//! Frames: one byte of kind, four of length (big endian), then the body.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Largest body either side sends or accepts. Certificates and requests are far smaller.
pub const MAX_FRAME: usize = 64 * 1024;

/// A frame read or written badly.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("frame of {0} bytes, more than {MAX_FRAME}")]
    TooLarge(usize),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

/// Writes one frame and flushes it.
pub async fn write_frame(
    w: &mut (impl AsyncWrite + Unpin),
    kind: u8,
    body: &[u8],
) -> Result<(), FrameError> {
    if body.len() > MAX_FRAME {
        return Err(FrameError::TooLarge(body.len()));
    }
    let mut buf = Vec::with_capacity(5 + body.len());
    buf.push(kind);
    // At most MAX_FRAME, checked above.
    buf.extend_from_slice(&(body.len() as u32).to_be_bytes());
    buf.extend_from_slice(body);
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

/// Waits for the first byte of the next frame: its kind, or `None` at the end of the input
/// (between frames).
pub async fn read_kind(r: &mut (impl AsyncRead + Unpin)) -> Result<Option<u8>, FrameError> {
    let mut kind = [0u8; 1];
    match r.read(&mut kind).await? {
        0 => Ok(None),
        _ => Ok(Some(kind[0])),
    }
}

/// The rest of a frame whose kind was read: its length, checked against [`MAX_FRAME`] before
/// anything is allocated, then its body. A frame cut short is an error.
pub async fn read_body(r: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>, FrameError> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(FrameError::TooLarge(len));
    }
    let mut body = vec![0; len];
    r.read_exact(&mut body).await?;
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_frame_is_its_kind_its_length_and_its_body() -> Result<(), FrameError> {
        let mut out = Vec::new();
        write_frame(&mut out, b'H', b"{}").await?;
        assert_eq!(out, b"H\x00\x00\x00\x02{}");
        let mut r = out.as_slice();
        assert_eq!(read_kind(&mut r).await?, Some(b'H'));
        assert_eq!(read_body(&mut r).await?, b"{}");
        assert_eq!(read_kind(&mut r).await?, None);
        Ok(())
    }

    #[tokio::test]
    async fn a_length_over_the_bound_is_refused_before_its_body_is_read() {
        // No body follows: the refusal comes from the length alone.
        let head = ((MAX_FRAME + 1) as u32).to_be_bytes();
        let mut r = &head[..];
        assert!(matches!(
            read_body(&mut r).await,
            Err(FrameError::TooLarge(n)) if n == MAX_FRAME + 1
        ));
        let mut out = Vec::new();
        assert!(matches!(
            write_frame(&mut out, b'R', &vec![b' '; MAX_FRAME + 1]).await,
            Err(FrameError::TooLarge(_))
        ));
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn the_bound_itself_is_accepted() -> Result<(), FrameError> {
        let mut out = Vec::new();
        write_frame(&mut out, b'R', &vec![b' '; MAX_FRAME]).await?;
        let mut r = &out[1..];
        assert_eq!(read_body(&mut r).await?.len(), MAX_FRAME);
        Ok(())
    }

    #[tokio::test]
    async fn a_frame_cut_short_is_an_error() {
        let mut r: &[u8] = b"\x00\x00\x00\x05{}";
        assert!(matches!(read_body(&mut r).await, Err(FrameError::Io(_))));
    }
}
