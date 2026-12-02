use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Block {
    pub index: u64,
    pub timestamp: String,
    pub data: String,
    pub previous_hash: String,
    pub hash: String,
}

impl Block {
    pub fn calculate_hash(&self) -> String {
        let content =
            serde_json::json!([self.index, self.timestamp, self.data, self.previous_hash]);

        hex::encode(Sha256::digest(content.to_string().as_bytes()))
    }

    pub fn new(index: u64, data: String, previous_hash: String) -> Self {
        let mut block = Self {
            index,
            timestamp: time::OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)
                .expect("Invalid timestamp"),
            data,
            previous_hash,
            hash: String::new(),
        };

        block.hash = block.calculate_hash();
        block
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Blockchain {
    pub blocks: Vec<Block>,
}

impl Blockchain {
    pub fn new() -> Self {
        Self {
            blocks: vec![Block::new(0, "Genesis Block".to_string(), "0".repeat(64))],
        }
    }

    pub fn add(&mut self, data: String) -> Result<Block, String> {
        if !self.verify() {
            return Err("Invalid blockchain".into());
        }

        let previous = self.blocks.last().ok_or("Empty blockchain")?;

        let block = Block::new(self.blocks.len() as u64, data, previous.hash.clone());

        self.blocks.push(block.clone());

        Ok(block)
    }

    pub fn verify(&self) -> bool {
        if self.blocks.is_empty() {
            return false;
        }

        for (i, block) in self.blocks.iter().enumerate() {
            if block.index != i as u64 {
                return false;
            }

            if block.hash != block.calculate_hash() {
                return false;
            }

            let expected = if i == 0 {
                "0".repeat(64)
            } else {
                self.blocks[i - 1].hash.clone()
            };

            if block.previous_hash != expected {
                return false;
            }
        }

        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_valid() {
        assert!(Blockchain::new().verify());
    }

    #[test]
    fn append_valid() {
        let mut chain = Blockchain::new();

        chain.add("Encrypted record".into()).unwrap();

        assert!(chain.verify());
    }

    #[test]
    fn tampering_detected() {
        let mut chain = Blockchain::new();

        chain.add("Record 1".into()).unwrap();
        chain.add("Record 2".into()).unwrap();

        chain.blocks[1].data = "Modified".into();

        assert!(!chain.verify());
    }

    #[test]
    fn broken_link_detected() {
        let mut chain = Blockchain::new();

        chain.add("Record 1".into()).unwrap();
        chain.add("Record 2".into()).unwrap();

        chain.blocks[1].data = "Modified".into();
        chain.blocks[1].hash = chain.blocks[1].calculate_hash();

        assert!(!chain.verify());
    }

    #[test]
    fn empty_chain_rejected() {
        let chain = Blockchain { blocks: Vec::new() };

        assert!(!chain.verify());
    }
}
