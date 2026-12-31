#[derive(Serialize)] struct M { #[serde(skip_serializing_if = "Option::is_none")] a: Option<u8> }
