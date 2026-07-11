use anyhow::{Result, bail};

pub(crate) fn build_dns_query(id: u16, hostname: &str) -> Result<Vec<u8>> {
    if hostname.is_empty() {
        bail!("DNS hostname is empty");
    }

    let labels: Vec<&str> = hostname.split('.').collect();
    let mut qname_len = 0usize;
    for label in &labels {
        if label.is_empty() {
            bail!("DNS hostname contains an empty label");
        }
        if label.len() > 63 {
            bail!("DNS label too long: '{}' (max 63)", label);
        }
        qname_len += 1 + label.len();
    }
    if qname_len + 1 > 255 {
        bail!("DNS hostname too long (max 255 bytes in qname)");
    }

    let mut buf = Vec::with_capacity(512);

    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&[0x01, 0x00]);
    buf.extend_from_slice(&[0x00, 0x01]);
    buf.extend_from_slice(&[0x00, 0x00]);
    buf.extend_from_slice(&[0x00, 0x00]);
    buf.extend_from_slice(&[0x00, 0x00]);

    for label in labels {
        let len = u8::try_from(label.len()).map_err(|_| anyhow::anyhow!("DNS label too long"))?;
        buf.push(len);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);

    buf.extend_from_slice(&[0x00, 0x01]);
    buf.extend_from_slice(&[0x00, 0x01]);

    Ok(buf)
}

pub(crate) fn parse_dns_response(expected_id: u16, response: &[u8]) -> Result<std::net::IpAddr> {
    if response.len() < 12 {
        bail!("DNS response too short");
    }

    let id = u16::from_be_bytes([response[0], response[1]]);
    if id != expected_id {
        bail!("DNS response ID mismatch");
    }

    let flags = u16::from_be_bytes([response[2], response[3]]);
    let rcode = flags & 0x000F;
    if rcode != 0 {
        bail!("DNS query failed with rcode {rcode}");
    }

    let ancount = u16::from_be_bytes([response[6], response[7]]);
    if ancount == 0 {
        bail!("DNS response has no answers");
    }

    let mut pos = 12;
    while pos < response.len() {
        let len = response[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if len >= 0xC0 {
            pos += 2;
            break;
        }
        pos += 1 + len;
    }
    pos += 4;

    for _ in 0..ancount {
        if pos >= response.len() {
            break;
        }

        if pos < response.len() && response[pos] >= 0xC0 {
            pos += 2;
        } else {
            while pos < response.len() {
                let len = response[pos] as usize;
                if len == 0 {
                    pos += 1;
                    break;
                }
                if len >= 0xC0 {
                    pos += 2;
                    break;
                }
                pos += 1 + len;
            }
        }

        if pos + 10 > response.len() {
            break;
        }

        let rtype = u16::from_be_bytes([response[pos], response[pos + 1]]);
        let rdlength = u16::from_be_bytes([response[pos + 8], response[pos + 9]]) as usize;
        pos += 10;

        if pos + rdlength > response.len() {
            break;
        }

        if rtype == 1 && rdlength == 4 {
            let ip = std::net::Ipv4Addr::new(
                response[pos],
                response[pos + 1],
                response[pos + 2],
                response[pos + 3],
            );
            return Ok(std::net::IpAddr::V4(ip));
        }

        if rtype == 28 && rdlength == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&response[pos..pos + 16]);
            return Ok(std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets)));
        }

        pos += rdlength;
    }

    bail!("No A or AAAA record found in DNS response")
}

pub(crate) mod rand {
    pub fn random() -> u16 {
        use rand::Rng;
        rand::rng().random::<u16>()
    }
}
