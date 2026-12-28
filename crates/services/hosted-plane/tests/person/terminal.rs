//! A terminal of its own, from which a test asks on the socket for people.
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};

/// A process at another terminal passes on what comes to `door`. It ends with this value.
pub struct Terminal {
    door: PathBuf,
    relay: Child,
    said: BufReader<ChildStdout>,
}

impl Terminal {
    /// `operators` is the socket for people. The door is beside the profile.
    pub fn beside(operators: &Path) -> Self {
        let profile = operators.parent().expect("a socket is in a profile");
        let door = profile.with_extension("by");
        let root = std::env::var("FOS_REPO_ROOT").map_or_else(
            |_| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.."),
            PathBuf::from,
        );
        let mut relay = Command::new("python3")
            .arg(root.join("scripts/test_hst02_e2e.py"))
            .arg("--pass-on")
            .args([operators, &door])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start a person");
        let mut said = BufReader::new(relay.stdout.take().expect("a person answers"));
        let mut line = String::new();
        said.read_line(&mut line).expect("the word of a person");
        assert_eq!(line, "listening\n", "nobody came to the terminal");
        Self { door, relay, said }
    }

    pub fn door(&self) -> &Path {
        &self.door
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        drop(self.relay.stdin.take());
        // It closes its output when it ends, and the door is gone by then.
        drop(self.said.read_to_end(&mut Vec::new()));
        drop(self.relay.wait());
    }
}
