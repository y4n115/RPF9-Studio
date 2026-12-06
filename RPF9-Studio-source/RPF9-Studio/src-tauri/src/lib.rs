pub mod rpf_engine;

use rpf_engine::{ArchiveInfo, PatchOp};

#[tauri::command]
fn open_disk_folder(path: String) -> Result<ArchiveInfo, String> {
    rpf_engine::open_disk_folder(path)
}

#[tauri::command]
fn read_folder_file(
    root_path: String,
    relative_path: String,
    offset: u64,
    length: usize,
) -> Result<Vec<u8>, String> {
    rpf_engine::read_folder_file(root_path, relative_path, offset, length)
}

#[tauri::command]
fn open_rpf(path: String) -> Result<ArchiveInfo, String> {
    rpf_engine::open_rpf(path)
}

#[tauri::command]
fn set_rpf9_executable(path: String) -> Result<String, String> {
    rpf_engine::set_rpf9_executable(path)
}

#[tauri::command]
fn set_rpf9_names_file(path: String) -> Result<usize, String> {
    rpf_engine::set_rpf9_names_file(path)
}

#[tauri::command]
fn read_slice(path: String, offset: u64, length: usize) -> Result<Vec<u8>, String> {
    rpf_engine::read_slice(path, offset, length)
}

#[tauri::command]
fn read_entry(
    path: String,
    offset: u64,
    size: u64,
    stored_size: Option<u64>,
    encoding: Option<String>,
) -> Result<Vec<u8>, String> {
    rpf_engine::read_entry(path, offset, size, stored_size, encoding)
}

#[tauri::command]
fn repack_rpf(
    source_path: String,
    output_path: String,
    operations: Vec<PatchOp>,
) -> Result<String, String> {
    rpf_engine::repack_rpf(source_path, output_path, operations)
}

#[tauri::command]
fn generate_sample_rpf9(output_path: String) -> Result<String, String> {
    rpf_engine::generate_sample_rpf9(output_path)
}

#[tauri::command]
fn open_nested_archive(
    source_path: String,
    offset: u64,
    size: u64,
    stored_size: Option<u64>,
    encoding: Option<String>,
) -> Result<ArchiveInfo, String> {
    rpf_engine::open_nested_archive(source_path, offset, size, stored_size, encoding)
}

#[tauri::command]
fn close_nested_archive(path: String) -> Result<(), String> {
    rpf_engine::close_nested_archive(path)
}

#[tauri::command]
fn extract_entry(
    source_path: String,
    offset: u64,
    length: usize,
    output_path: String,
) -> Result<String, String> {
    rpf_engine::extract_slice(source_path, offset, length as u64, output_path)
}

#[tauri::command]
fn extract_archive_entry(
    source_path: String,
    offset: u64,
    size: u64,
    stored_size: Option<u64>,
    encoding: Option<String>,
    output_path: String,
) -> Result<String, String> {
    rpf_engine::extract_entry_file(
        source_path,
        offset,
        size,
        stored_size,
        encoding,
        output_path,
    )
}

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .invoke_handler(tauri::generate_handler![
            open_disk_folder,
            read_folder_file,
            open_rpf,
            set_rpf9_executable,
            set_rpf9_names_file,
            read_slice,
            read_entry,
            extract_archive_entry,
            open_nested_archive,
            close_nested_archive,
            repack_rpf,
            generate_sample_rpf9,
            extract_entry
        ])
        .run(tauri::generate_context!())
        .expect("error while running RPF9 Studio");
}
