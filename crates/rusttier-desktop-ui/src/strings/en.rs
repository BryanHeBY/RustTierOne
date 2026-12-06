//! English translations for the shared desktop UI.

use super::Strings;

pub(super) const CATALOG: Strings = Strings {
    online: "Online",
    offline: "Offline",
    join_title: "Join RustTier Network",
    join_button: "Join",
    join_description: "Enter a 16-digit network ID",
    invalid_network_id: "Enter a 16-digit hexadecimal network ID.",
    connecting: "Connecting to RustTierOne…",
    service_unavailable: "Could not connect to the RustTierOne service",
    #[cfg(windows)]
    authorize: "Authorize Desktop Access…",
    refresh: "Refresh",
    sign_in: "Open Sign-In Page…",
    managed: "Allow Managed Addresses and Routes",
    global: "Allow Global Addresses and Routes",
    default_route: "Allow Default Route",
    dns: "Allow DNS",
    leave: "Leave Network",
    unnamed: "Network",
    busy: "The RustTier service is busy. Try again in a moment.",
    import: "Import from ZeroTier…",
    #[cfg(windows)]
    import_summary: "What will be imported",
    #[cfg(windows)]
    import_switch_action: "Import and switch services",
    #[cfg(windows)]
    import_start_action: "Start import",
    #[cfg(windows)]
    import_cancel: "Cancel",
    #[cfg(windows)]
    import_title: "Import from ZeroTier",
    #[cfg(windows)]
    import_ready: "Import these settings and switch to RustTierOne?",
    #[cfg(windows)]
    import_offline_ready: "Import these settings while both services are stopped?",
    import_failed: "The ZeroTier import did not complete.",
    import_completed: "The ZeroTier identity and settings were imported.",
    source_directory: "Source",
    destination_directory: "Destination",
    node_address: "Node address",
    networks: "Networks",
    moons: "Moons",
    global_settings: "Global settings",
    backup: "Backup",
    #[cfg(windows)]
    old_service_running: "The ZeroTier service is running. It will be stopped during the switch.",
    #[cfg(windows)]
    old_service_stopped: "The ZeroTier service is stopped.",
    existing_identity: "The target identity will be backed up and replaced.",
    statuses: [
        "Connected",
        "Requesting configuration",
        "Access denied",
        "Network not found",
        "Network interface error",
        "Client too old",
        "Sign-in required",
        "Unknown status",
    ],
};
