//! Set both native window icon sizes from the embedded multi-resolution resource
//! using per-window DPI metrics, and raise secondary windows when reopened.
use std::ffi::c_void;

type Hwnd = *mut c_void;

const IMAGE_ICON: u32 = 1;
const LR_SHARED: u32 = 0x8000;
const WM_SETICON: u32 = 0x80;
const SM_CXICON: i32 = 11;
const SM_CYICON: i32 = 12;
const SM_CXSMICON: i32 = 49;
const SM_CYSMICON: i32 = 50;
const GW_OWNER: u32 = 4;
const SW_SHOW: i32 = 5;
const SW_RESTORE: i32 = 9;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> *mut c_void;
    fn GetCurrentThreadId() -> u32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn LoadImageW(
        module: *mut c_void,
        name: *const u16,
        kind: u32,
        x: i32,
        y: i32,
        flags: u32,
    ) -> Hwnd;
    fn EnumThreadWindows(
        thread: u32,
        callback: unsafe extern "system" fn(Hwnd, isize) -> i32,
        data: isize,
    ) -> i32;
    fn IsWindowVisible(window: Hwnd) -> i32;
    fn IsIconic(window: Hwnd) -> i32;
    fn GetWindow(window: Hwnd, command: u32) -> Hwnd;
    fn GetWindowTextW(window: Hwnd, buffer: *mut u16, max_count: i32) -> i32;
    fn SendMessageW(window: Hwnd, message: u32, wparam: usize, lparam: isize) -> isize;
    fn GetSystemMetrics(index: i32) -> i32;
    fn GetDpiForWindow(window: Hwnd) -> u32;
    fn GetSystemMetricsForDpi(index: i32, dpi: u32) -> i32;
    fn ShowWindow(window: Hwnd, command: i32) -> i32;
    fn BringWindowToTop(window: Hwnd) -> i32;
    fn SetForegroundWindow(window: Hwnd) -> i32;
}

unsafe fn metric_for_window(window: Hwnd, index: i32) -> i32 {
    // SAFETY: GetDpiForWindow and GetSystemMetricsForDpi are standard user32 APIs
    // on Windows 10 1607+ / Windows 11. Fall back to GetSystemMetrics if DPI is 0.
    unsafe {
        let dpi = GetDpiForWindow(window);
        if dpi != 0 {
            GetSystemMetricsForDpi(index, dpi)
        } else {
            GetSystemMetrics(index)
        }
    }
}

unsafe fn apply_icons_to_window(module: *mut c_void, window: Hwnd) -> bool {
    // SAFETY: resource ID 1 is linked by build.rs. LR_SHARED makes the OS own
    // the icon handles for the module lifetime; do not call DestroyIcon on them.
    unsafe {
        let small = LoadImageW(
            module,
            std::ptr::without_provenance::<u16>(1),
            IMAGE_ICON,
            metric_for_window(window, SM_CXSMICON),
            metric_for_window(window, SM_CYSMICON),
            LR_SHARED,
        );
        let large = LoadImageW(
            module,
            std::ptr::without_provenance::<u16>(1),
            IMAGE_ICON,
            metric_for_window(window, SM_CXICON),
            metric_for_window(window, SM_CYICON),
            LR_SHARED,
        );
        if small.is_null() || large.is_null() {
            return false;
        }
        SendMessageW(window, WM_SETICON, 0, small as isize);
        SendMessageW(window, WM_SETICON, 1, large as isize);
        true
    }
}

struct InstallState {
    module: *mut c_void,
    applied: bool,
}

unsafe extern "system" fn apply(window: Hwnd, data: isize) -> i32 {
    // SAFETY: EnumThreadWindows synchronously passes our live InstallState pointer.
    // Only visible unowned windows on this UI thread are modified.
    unsafe {
        let state = &mut *(data as *mut InstallState);
        if IsWindowVisible(window) != 0
            && GetWindow(window, GW_OWNER).is_null()
            && apply_icons_to_window(state.module, window)
        {
            state.applied = true;
        }
    }
    1
}

pub fn install(language: crate::localization::Language) -> Result<(), slint::PlatformError> {
    // SAFETY: Enumeration is synchronous and scoped to the current thread.
    unsafe {
        let mut state = InstallState {
            module: GetModuleHandleW(std::ptr::null()),
            applied: false,
        };
        EnumThreadWindows(
            GetCurrentThreadId(),
            apply,
            &mut state as *mut InstallState as isize,
        );
        if !state.applied {
            return Err(slint::PlatformError::Other(
                language
                    .tr("Could not install the Lazarus window icon")
                    .into(),
            ));
        }
    }
    Ok(())
}

struct FocusState<'a> {
    module: *mut c_void,
    titles: &'a [&'a str],
}

unsafe extern "system" fn focus_matching(window: Hwnd, data: isize) -> i32 {
    // SAFETY: EnumThreadWindows synchronously passes our live FocusState pointer.
    unsafe {
        let state = &*(data as *const FocusState<'_>);
        if IsWindowVisible(window) == 0 || !GetWindow(window, GW_OWNER).is_null() {
            return 1;
        }
        let mut buffer = [0u16; 256];
        let len = GetWindowTextW(window, buffer.as_mut_ptr(), buffer.len() as i32);
        if len <= 0 {
            return 1;
        }
        let title = String::from_utf16_lossy(&buffer[..len as usize]);
        if state.titles.iter().any(|candidate| *candidate == title) {
            let _ = apply_icons_to_window(state.module, window);
            ShowWindow(
                window,
                if IsIconic(window) != 0 {
                    SW_RESTORE
                } else {
                    SW_SHOW
                },
            );
            BringWindowToTop(window);
            SetForegroundWindow(window);
            return 0;
        }
    }
    1
}

pub fn focus_window_by_titles(titles: &[&str]) {
    // SAFETY: Enumeration is synchronous and scoped to the current UI thread.
    unsafe {
        let state = FocusState {
            module: GetModuleHandleW(std::ptr::null()),
            titles,
        };
        EnumThreadWindows(
            GetCurrentThreadId(),
            focus_matching,
            &state as *const FocusState<'_> as isize,
        );
    }
}
