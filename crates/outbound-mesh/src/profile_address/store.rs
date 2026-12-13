//! Local cache for the last successful Profile allocation (spec §15.10.3).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ring::digest::{Context, SHA256};
use ring::rand::{SecureRandom, SystemRandom};

use crate::net::IpNet;

const MAX_RECORD_BYTES: u64 = 256;

/// Last successful addresses for one Profile and one device.
pub struct Store {
    path: PathBuf,
}

impl Store {
    /// Use an existing private state directory and a stable, unique Profile identifier.
    pub fn new(directory: &Path, network: &str, instance_id: &str) -> Self {
        let mut hash = Context::new(&SHA256);
        hash.update(&(network.len() as u64).to_be_bytes());
        hash.update(network.as_bytes());
        hash.update(instance_id.as_bytes());
        let id = URL_SAFE_NO_PAD.encode(hash.finish());
        Self {
            path: directory.join(format!("profile-address-{id}.json")),
        }
    }

    pub(super) fn load(&self) -> io::Result<[Option<IpNet>; 2]> {
        self.read_record().map_err(redact)
    }

    pub(super) fn save(&self, addresses: [Option<IpNet>; 2]) -> io::Result<()> {
        let record = [encode(addresses[0], true)?, encode(addresses[1], false)?];
        let bytes = serde_json::to_vec(&record).map_err(|_| invalid_record())?;
        self.replace_record(&bytes).map_err(redact)
    }

    fn read_record(&self) -> io::Result<[Option<IpNet>; 2]> {
        match fs::symlink_metadata(&self.path) {
            Ok(metadata) if metadata.is_file() => {}
            Ok(_) => return Err(invalid_record()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok([None; 2]),
            Err(error) => return Err(error),
        }
        let mut bytes = Vec::new();
        File::open(&self.path)?
            .take(MAX_RECORD_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(invalid_record());
        }
        let [v4, v6]: [Option<&str>; 2] =
            serde_json::from_slice(&bytes).map_err(|_| invalid_record())?;
        Ok([decode(v4, true)?, decode(v6, false)?])
    }

    fn replace_record(&self, bytes: &[u8]) -> io::Result<()> {
        let temporary = self.path.with_extension(temporary_id()?);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        let result = file.write_all(bytes).and_then(|()| file.sync_all());
        drop(file);
        let result = result.and_then(|()| fs::rename(&temporary, &self.path));
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result?;
        #[cfg(unix)]
        File::open(self.path.parent().ok_or_else(invalid_record)?)?.sync_all()?;
        Ok(())
    }
}

fn encode(address: Option<IpNet>, v4: bool) -> io::Result<Option<String>> {
    address
        .map(|net| {
            validate(net, v4)?;
            Ok(format!("{}/{}", net.address(), net.prefix()))
        })
        .transpose()
}

fn decode(text: Option<&str>, v4: bool) -> io::Result<Option<IpNet>> {
    text.map(|text| validate(IpNet::parse(text).ok_or_else(invalid_record)?, v4))
        .transpose()
}

fn validate(net: IpNet, v4: bool) -> io::Result<IpNet> {
    let max_prefix = if v4 { 30 } else { 126 };
    if net.is_ipv4() == v4 && (8..=max_prefix).contains(&net.prefix()) && net.is_host(net.address())
    {
        Ok(net)
    } else {
        Err(invalid_record())
    }
}

fn temporary_id() -> io::Result<String> {
    let mut bytes = [0; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| io::ErrorKind::Other)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn invalid_record() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn redact(error: io::Error) -> io::Error {
    error.kind().into()
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub(in crate::profile_address) struct TestDirectory(pub(in crate::profile_address) PathBuf);

    impl TestDirectory {
        pub(in crate::profile_address) fn new() -> Self {
            let id = temporary_id().unwrap();
            let path = std::env::temp_dir().join(format!("mesh-profile-addresses-{id}"));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn reloads_exact_hosts_and_replaces_both_families() {
        let directory = TestDirectory::new();
        let open = || Store::new(&directory.0, "sample", "device-a");
        assert_eq!(open().load().unwrap(), [None; 2]);
        let v4 = IpNet::parse("192.0.2.3/29").unwrap();
        let v6 = IpNet::parse("2001:db8::b/124").unwrap();
        open().save([Some(v4), Some(v6)]).unwrap();
        let exact = |net: IpNet| (net.address(), net.prefix());
        assert_eq!(
            open().load().unwrap().map(|net| net.map(exact)),
            [Some(exact(v4)), Some(exact(v6))]
        );
        open().save([None, Some(v6)]).unwrap();
        assert_eq!(
            open().load().unwrap().map(|net| net.map(exact)),
            [None, Some(exact(v6))]
        );
    }

    #[test]
    fn scopes_records_to_the_profile_and_device() {
        let directory = TestDirectory::new();
        let open = |network, device| Store::new(&directory.0, network, device);
        let original = open("../sample", "device-a");
        assert_eq!(original.path.parent(), Some(directory.0.as_path()));
        original.save([IpNet::parse("192.0.2.3/29"), None]).unwrap();
        assert_eq!(open("../sample", "device-b").load().unwrap(), [None; 2]);
        assert_eq!(open("../other", "device-a").load().unwrap(), [None; 2]);
    }

    #[test]
    fn rejects_invalid_records_and_limits_reads() {
        let directory = TestDirectory::new();
        let store = Store::new(&directory.0, "sample", "device-a");
        let v4 = IpNet::parse("192.0.2.3/29");
        store.save([v4, None]).unwrap();
        assert_eq!(
            store.save([None, v4]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(store.load().unwrap()[0].is_some());
        let oversized = [b' '; MAX_RECORD_BYTES as usize + 1];
        for invalid in [br#"["192.0.2.7/29",null]"#.as_slice(), oversized.as_slice()] {
            fs::write(&store.path, invalid).unwrap();
            assert_eq!(store.load().unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
    }
}
