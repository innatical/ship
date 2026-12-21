use std::{cmp::Ordering, fmt, str::FromStr};

/// A release version: `MAJOR.MINOR.PATCH` with an optional `-pre` part. A leading `v` is allowed and `+build`
/// metadata is ignored.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Version {
    pub core: [u64; 3],
    pub pre: Option<String>,
}

impl Version {
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let text = text.strip_prefix('v').unwrap_or(text);
        let text = text.split_once('+').map_or(text, |(text, _)| text);
        let (core, pre) = match text.split_once('-') {
            Some((_, "")) => return None,
            Some((core, pre)) => (core, Some(pre.to_owned())),
            None => (text, None),
        };
        let mut parts = core.split('.').map(|part| {
            let digits = !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
            digits.then(|| part.parse().ok()).flatten()
        });
        let core = [parts.next()??, parts.next()??, parts.next()??];
        parts.next().is_none().then_some(Self { core, pre })
    }

    pub fn is_prerelease(&self) -> bool {
        self.pre.is_some()
    }
}

impl FromStr for Version {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text).ok_or_else(|| format!("{text:?} isn't a version like 1.2.3 or 1.2.3-beta.1"))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [major, minor, patch] = self.core;
        write!(f, "{major}.{minor}.{patch}")?;
        if let Some(pre) = &self.pre {
            write!(f, "-{pre}")?;
        }
        Ok(())
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.core.cmp(&other.core).then_with(|| match (&self.pre, &other.pre) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some(a), Some(b)) => {
                let number = |text: &str| text.rsplit('.').next().and_then(|n| n.parse::<u64>().ok());
                number(a).cmp(&number(b)).then_with(|| a.cmp(b))
            }
        })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    #[test]
    fn parses() {
        assert_eq!(v("v1.2.3").core, [1, 2, 3]);
        assert_eq!(v("1.2.3-beta.1").pre.as_deref(), Some("beta.1"));
        assert_eq!(Version::parse("v1.2.3+x"), Version::parse("1.2.3"));
        assert_eq!(v("1.2.3-rc.1+build.5").to_string(), "1.2.3-rc.1");
        for bad in ["1.2", "1.2.3.4", "", "v", "1.2.x", "1.2.3-", "1..3", "+1.2.3"] {
            assert_eq!(Version::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn orders() {
        assert!(v("1.2.0") > v("1.1.9"));
        assert!(v("1.10.0") > v("1.9.0"));
        assert!(v("1.2.0") > v("1.2.0-beta.2"));
        assert!(v("1.2.0-beta.10") > v("1.2.0-beta.9"));
        assert!(v("1.2.0-rc") > v("1.2.0-beta"));
        assert_eq!(v("1.2.0+a").cmp(&v("v1.2.0+b")), Ordering::Equal);
    }
}
