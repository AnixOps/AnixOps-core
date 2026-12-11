/// Reproduce a particular routing index in a test or a fuzz transcript.
pub fn fixed_index(index: u32) -> impl FnMut(&mut [u8]) {
    move |out| out.copy_from_slice(&index.to_le_bytes())
}
