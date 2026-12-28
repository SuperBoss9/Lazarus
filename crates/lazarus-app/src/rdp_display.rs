//! Local work area used to size an automatic windowed RDP session.
use crate::rdp::{LaunchError, WorkArea};

#[cfg(windows)]
pub fn current_work_area() -> Result<WorkArea, LaunchError> {
    win::current_work_area().ok_or(LaunchError::WorkArea)
}

#[cfg(not(windows))]
pub fn current_work_area() -> Result<WorkArea, LaunchError> {
    Err(LaunchError::WorkArea)
}

#[cfg(windows)]
mod win {
    use crate::rdp::WorkArea;
    use std::ffi::c_void;

    type Handle = *mut c_void;

    const MONITOR_DEFAULTTOPRIMARY: u32 = 1;
    const MONITOR_DEFAULTTONEAREST: u32 = 2;
    const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
    const GW_OWNER: u32 = 4;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct MonitorInfo {
        size: u32,
        monitor: Rect,
        work: Rect,
        flags: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentThreadId() -> u32;
        fn GetCurrentProcessId() -> u32;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetForegroundWindow() -> Handle;
        fn GetWindowThreadProcessId(window: Handle, process: *mut u32) -> u32;
        fn EnumThreadWindows(
            thread: u32,
            callback: unsafe extern "system" fn(Handle, isize) -> i32,
            data: isize,
        ) -> i32;
        fn IsWindowVisible(window: Handle) -> i32;
        fn GetWindow(window: Handle, command: u32) -> Handle;
        fn MonitorFromWindow(window: Handle, flags: u32) -> Handle;
        fn MonitorFromPoint(point: Point, flags: u32) -> Handle;
        fn GetMonitorInfoW(monitor: Handle, info: *mut MonitorInfo) -> i32;
        fn GetDpiForWindow(window: Handle) -> u32;
        fn GetDpiForSystem() -> u32;
        fn AdjustWindowRectExForDpi(
            rect: *mut Rect,
            style: u32,
            menu: i32,
            ex_style: u32,
            dpi: u32,
        ) -> i32;
    }

    unsafe extern "system" fn first_window(window: Handle, data: isize) -> i32 {
        // SAFETY: EnumThreadWindows synchronously passes our live Handle slot.
        unsafe {
            if IsWindowVisible(window) != 0 && GetWindow(window, GW_OWNER).is_null() {
                *(data as *mut Handle) = window;
                return 0;
            }
        }
        1
    }

    fn lazarus_window() -> Handle {
        // SAFETY: Plain user32 queries; the enumeration callback only writes `found`.
        unsafe {
            let foreground = GetForegroundWindow();
            if !foreground.is_null() {
                let mut process = 0;
                GetWindowThreadProcessId(foreground, &mut process);
                if process == GetCurrentProcessId() {
                    return foreground;
                }
            }
            let mut found: Handle = std::ptr::null_mut();
            EnumThreadWindows(
                GetCurrentThreadId(),
                first_window,
                &mut found as *mut Handle as isize,
            );
            found
        }
    }

    pub fn current_work_area() -> Option<WorkArea> {
        let window = lazarus_window();
        // SAFETY: Handles come from user32; out-parameters are valid local structs.
        unsafe {
            let monitor = if window.is_null() {
                MonitorFromPoint(Point { x: 0, y: 0 }, MONITOR_DEFAULTTOPRIMARY)
            } else {
                MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST)
            };
            if monitor.is_null() {
                return None;
            }
            let mut info = MonitorInfo {
                size: size_of::<MonitorInfo>() as u32,
                monitor: Rect::default(),
                work: Rect::default(),
                flags: 0,
            };
            if GetMonitorInfoW(monitor, &mut info) == 0 {
                return None;
            }
            let mut dpi = if window.is_null() {
                0
            } else {
                GetDpiForWindow(window)
            };
            if dpi == 0 {
                dpi = GetDpiForSystem();
            }
            let mut frame = Rect::default();
            if AdjustWindowRectExForDpi(&mut frame, WS_OVERLAPPEDWINDOW, 0, 0, dpi) == 0 {
                return None;
            }
            // A maximized window hides its resize borders outside the work area.
            let caption = -frame.top - frame.bottom;
            Some(WorkArea {
                left: info.work.left,
                top: info.work.top,
                right: info.work.right,
                bottom: info.work.bottom,
                caption,
            })
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn local_work_area_is_usable() {
        let area = super::current_work_area().unwrap();
        assert!(area.right - area.left >= 200);
        assert!(area.bottom - area.top >= 200);
        assert!(area.caption > 0);
    }
}
