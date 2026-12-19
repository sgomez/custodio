#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    custodio_cli::flatpak_override::fuzz_flatpak_override(data);
});
