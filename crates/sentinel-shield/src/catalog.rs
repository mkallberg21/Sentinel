//! Remote-access tools that let someone else see or control this device.
//!
//! "Install this app so I can help you" is the step that turns a fake bank or tech-support
//! call into an emptied account: the caller watches one-time codes arrive and moves the
//! money themselves. Only tools that are controlled FROM elsewhere are listed; apps that
//! control other computers (for example Microsoft Remote Desktop on a phone) are not a risk
//! to this device and are left out.
//!
//! Android ids were each checked against their Google Play listing (13 December 2026);
//! RustDesk is not on Play and its id comes from its source repository. Desktop process
//! names are the tools' usual executable names and should be confirmed per release.

/// One remote-access tool.
pub struct Tool {
    pub name: &'static str,
    /// Android package ids of the part that is controlled from elsewhere.
    pub android: &'static [&'static str],
    /// Desktop process names, lower case, without `.exe`.
    pub desktop: &'static [&'static str],
}

pub static REMOTE_ACCESS: &[Tool] = &[
    Tool { name: "AnyDesk", android: &["com.anydesk.anydeskandroid"], desktop: &["anydesk"] },
    Tool {
        name: "TeamViewer",
        android: &["com.teamviewer.quicksupport.market", "com.teamviewer.host.market"],
        desktop: &["teamviewer", "teamviewer_service", "tv_w32", "tv_x64"],
    },
    Tool { name: "RustDesk", android: &["com.carriez.flutter_hbb"], desktop: &["rustdesk"] },
    Tool { name: "AirDroid", android: &["com.sand.airdroid", "com.sand.airdroidbiz"], desktop: &[] },
    Tool { name: "Splashtop", android: &["com.splashtop.sos"], desktop: &["srservice", "srmanager", "strwinclt"] },
    Tool { name: "Zoho Assist", android: &["com.zoho.assist.agent"], desktop: &["zaservice", "zohoassist"] },
    Tool {
        name: "LogMeIn Rescue",
        android: &["com.logmein.rescuemobile"],
        desktop: &["lmi_rescue", "logmein", "lmiguardiansvc"],
    },
    Tool { name: "RealVNC Server", android: &["com.realvnc.server"], desktop: &["vncserver", "vncserverui", "winvnc"] },
    Tool {
        name: "ScreenConnect",
        android: &["com.screenconnect.androidclient"],
        desktop: &["screenconnect.clientservice", "screenconnect.windowsclient"],
    },
    Tool { name: "Chrome Remote Desktop", android: &[], desktop: &["remoting_host"] },
    Tool { name: "Quick Assist", android: &[], desktop: &["quickassist"] },
    Tool { name: "Windows Remote Assistance", android: &[], desktop: &["msra"] },
    Tool { name: "UltraViewer", android: &[], desktop: &["ultraviewer_desktop", "ultraviewer_service"] },
    Tool { name: "Supremo", android: &[], desktop: &["supremo", "supremoservice"] },
    Tool { name: "Ammyy Admin", android: &[], desktop: &["aa_v3"] },
    Tool { name: "Atera", android: &[], desktop: &["ateraagent"] },
    Tool { name: "GoTo Resolve", android: &[], desktop: &["gotoresolve", "g2ax_comm_customer"] },
];

/// The tool an Android package id belongs to.
pub fn android_tool(package: &str) -> Option<&'static Tool> {
    REMOTE_ACCESS.iter().find(|t| t.android.contains(&package))
}

/// The tool a desktop process name belongs to (any case, with or without `.exe` or a path).
pub fn desktop_tool(process: &str) -> Option<&'static Tool> {
    let base = process.rsplit(['/', '\\']).next().unwrap_or(process).to_ascii_lowercase();
    let base = base.strip_suffix(".exe").unwrap_or(&base);
    REMOTE_ACCESS.iter().find(|t| t.desktop.contains(&base))
}

/// Every Android package id in the catalogue, for the app's package-visibility `<queries>`
/// list (so no broad "see all apps" permission is needed to find them).
pub fn android_ids() -> impl Iterator<Item = &'static str> {
    REMOTE_ACCESS.iter().flat_map(|t| t.android.iter().copied())
}
