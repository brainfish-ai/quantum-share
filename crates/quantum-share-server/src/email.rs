//! Email content. Messages carry links and expiry times only, never secret content.

pub struct Message {
    pub subject: String,
    pub html: String,
    pub text: String,
}

/// Accepts a single plain address. Rejects anything that could add recipients or headers.
pub fn valid_address(addr: &str) -> bool {
    let Some((local, domain)) = addr.split_once('@') else {
        return false;
    };
    addr.len() <= 254
        && !local.is_empty()
        && local.len() <= 64
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains('@')
        && addr.chars().all(|c| {
            c.is_ascii_graphic()
                && !matches!(
                    c,
                    '<' | '>' | ',' | ';' | '"' | '(' | ')' | '[' | ']' | '\\'
                )
        })
}

/// Link keys are base64url. Anything else is refused rather than placed in an email.
pub fn valid_key(key: &str) -> bool {
    (16..=128).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Formats a Unix time as "9 December 2026, 04:39 UTC".
pub fn format_utc(unix: i64) -> String {
    const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    // Civil-from-days, Howard Hinnant's algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{day} {} {year}, {:02}:{:02} UTC",
        MONTHS[(month - 1) as usize],
        secs / 3600,
        (secs % 3600) / 60
    )
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

const FOOTER_TEXT: &str = "Quantum Share by Brainfish encrypts secrets in the browser. \
Someone entered this address to send you this email; we don't keep it.";

fn layout(title: &str, paragraphs: &[String], button: (&str, &str), after: &[String]) -> String {
    let p = |t: &String| {
        format!(
            r#"<p style="margin:0 0 16px;font-size:16px;line-height:24px;color:#262626">{t}</p>"#
        )
    };
    let body: String = paragraphs.iter().map(p).collect();
    let after: String = after.iter().map(p).collect();
    let (label, href) = button;
    format!(
        r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>{title}</title></head>
<body style="margin:0;padding:0;background:#fafafa">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#fafafa">
<tr><td align="center" style="padding:32px 16px">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;background:#ffffff;border:1px solid #e5e5e5;border-radius:8px">
<tr><td style="padding:32px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif">
<p style="margin:0 0 24px;font-size:14px;font-weight:600;color:#171717">Quantum Share <span style="font-weight:400;color:#737373">by Brainfish</span></p>
<h1 style="margin:0 0 16px;font-size:24px;line-height:32px;font-weight:700;color:#171717">{title}</h1>
{body}
<p style="margin:8px 0 24px"><a href="{href}" style="display:inline-block;padding:12px 20px;background:#a3e635;color:#262626;border:2px solid #0a0a0d;border-radius:8px;font-size:16px;font-weight:600;text-decoration:none">{label}</a></p>
<p style="margin:0 0 16px;font-size:14px;line-height:20px;color:#525252;word-break:break-all">Or paste this link into your browser: <a href="{href}" style="color:#216e4e">{href}</a></p>
{after}
<p style="margin:24px 0 0;padding-top:16px;border-top:1px solid #e5e5e5;font-size:12px;line-height:18px;color:#737373">{footer}</p>
</td></tr></table>
</td></tr></table>
</body>
</html>"#,
        title = escape(title),
        href = escape(href),
        label = escape(label),
        footer = escape(FOOTER_TEXT),
    )
}

pub struct SecretEmail<'a> {
    pub link: &'a str,
    pub includes_key: bool,
    pub has_passphrase: bool,
    pub one_time: bool,
    pub expires_at: i64,
}

pub fn secret_message(e: &SecretEmail) -> Message {
    let subject = "Someone sent you a secret".to_string();
    let expires = format_utc(e.expires_at);

    let mut notes = Vec::new();
    if !e.includes_key {
        notes.push(
            "This link has no key, so it can't open the secret by itself. The sender will give you \
             the key another way, such as a message or a call. Paste it in when the page asks."
                .to_string(),
        );
    }
    if e.has_passphrase {
        notes.push("You'll also need a passphrase from the sender.".to_string());
    }
    notes.push(if e.one_time {
        format!("It opens once, then it's deleted. If nobody opens it, it's deleted on {expires}.")
    } else {
        format!("It's deleted on {expires}.")
    });
    let ignore = "If you weren't expecting a secret, ignore this email. Nothing is shown until you open the link.".to_string();

    let intro = "Someone used Quantum Share to send you an encrypted secret.".to_string();
    let text = format!(
        "{intro}\n\nOpen it: {link}\n\n{notes}\n\n{ignore}\n\n--\n{FOOTER_TEXT}\n",
        link = e.link,
        notes = notes.join("\n\n"),
    );
    let mut paragraphs = vec![escape(&intro)];
    paragraphs.extend(notes.iter().map(|n| escape(n)));
    let html = layout(
        &subject,
        &paragraphs,
        ("Open the secret", e.link),
        &[escape(&ignore)],
    );
    Message {
        subject,
        html,
        text,
    }
}

pub fn reply_message(requests_url: &str, expires_at: i64) -> Message {
    let subject = "Someone replied to your request".to_string();
    let expires = format_utc(expires_at);
    let intro = "Someone replied to the secret request you made with Quantum Share.".to_string();
    let how =
        "The reply is encrypted to a key that only the browser you made the request in holds, \
               so this email can't show it. Open Quantum Share in that browser to read it."
            .to_string();
    let when = format!("Read it before {expires}. After that it's deleted.");
    let text = format!(
        "{intro}\n\n{how}\n\nYour requests: {requests_url}\n\n{when}\n\n--\n{FOOTER_TEXT}\n"
    );
    let html = layout(
        &subject,
        &[escape(&intro), escape(&how)],
        ("See your requests", requests_url),
        &[escape(&when)],
    );
    Message {
        subject,
        html,
        text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        for ok in [
            "a@b.co",
            "first.last+tag@example.com",
            "x_y@sub.example.org",
        ] {
            assert!(valid_address(ok), "{ok}");
        }
        for bad in [
            "",
            "a",
            "a@b",
            "@b.co",
            "a@.co",
            "a@b.co.",
            "a b@c.co",
            "a@b.co,c@d.co",
            "A <a@b.co>",
            "a@b@c.co",
            "a@b.co\r\nBcc: x@y.z",
            "a;b@c.co",
        ] {
            assert!(!valid_address(bad), "{bad:?}");
        }
    }

    #[test]
    fn keys() {
        assert!(valid_key("lGzQe0n6c5Jj3K9hY-_abcdefghijklmnopqrstuvw"));
        assert!(!valid_key("short"));
        assert!(!valid_key("has space and is long enough to pass"));
        assert!(!valid_key("has\"quote-and-is-long-enough-to-pass"));
    }

    #[test]
    fn utc_dates() {
        assert_eq!(format_utc(0), "1 January 1970, 00:00 UTC");
        assert_eq!(format_utc(1_796_791_140), "9 December 2026, 04:39 UTC");
        assert_eq!(format_utc(951_782_400), "29 February 2000, 00:00 UTC");
    }

    #[test]
    fn secret_email_without_key_says_so() {
        let m = secret_message(&SecretEmail {
            link: "https://share.example.com/s/abc",
            includes_key: false,
            has_passphrase: true,
            one_time: true,
            expires_at: 0,
        });
        assert!(m.text.contains("https://share.example.com/s/abc"));
        assert!(m.text.contains("has no key"));
        assert!(m.text.contains("passphrase"));
        assert!(m.html.contains("href=\"https://share.example.com/s/abc\""));
    }

    #[test]
    fn html_is_escaped() {
        let m = secret_message(&SecretEmail {
            link: "https://x.example/s/\"><script>",
            includes_key: true,
            has_passphrase: false,
            one_time: false,
            expires_at: 0,
        });
        assert!(!m.html.contains("<script>"));
    }
}
