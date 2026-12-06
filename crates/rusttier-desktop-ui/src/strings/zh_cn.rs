//! Simplified Chinese translations for the shared desktop UI.

use super::Strings;

pub(super) const CATALOG: Strings = Strings {
    online: "在线",
    offline: "离线",
    join_title: "加入 RustTier 网络",
    join_button: "加入",
    join_description: "输入 16 位网络 ID",
    invalid_network_id: "请输入 16 位十六进制网络 ID。",
    connecting: "正在连接 RustTierOne…",
    service_unavailable: "无法连接 RustTierOne 服务",
    #[cfg(windows)]
    authorize: "授权桌面访问…",
    refresh: "刷新",
    sign_in: "打开登录页面…",
    managed: "允许托管地址和路由",
    global: "允许全局地址和路由",
    default_route: "允许默认路由",
    dns: "允许 DNS",
    leave: "离开网络",
    unnamed: "网络",
    busy: "RustTier 服务正忙，请稍后重试。",
    import: "从 ZeroTier 导入…",
    #[cfg(windows)]
    import_summary: "将导入的内容",
    #[cfg(windows)]
    import_switch_action: "导入并切换服务",
    #[cfg(windows)]
    import_start_action: "开始导入",
    #[cfg(windows)]
    import_cancel: "取消",
    #[cfg(windows)]
    import_title: "从 ZeroTier 导入",
    #[cfg(windows)]
    import_ready: "导入以上设置并切换到 RustTierOne？",
    #[cfg(windows)]
    import_offline_ready: "要在两个服务均已停止时导入以上设置吗？",
    import_failed: "ZeroTier 导入未完成。",
    import_completed: "已导入 ZeroTier 身份和设置。",
    source_directory: "来源",
    destination_directory: "目标",
    node_address: "节点地址",
    networks: "网络",
    moons: "Moon",
    global_settings: "全局设置",
    backup: "备份",
    #[cfg(windows)]
    old_service_running: "ZeroTier 服务正在运行，切换时会停止该服务。",
    #[cfg(windows)]
    old_service_stopped: "ZeroTier 服务已停止。",
    existing_identity: "目标目录里的身份将先备份，再替换。",
    statuses: [
        "已连接",
        "正在请求配置",
        "访问被拒绝",
        "找不到网络",
        "网络接口错误",
        "客户端版本过旧",
        "需要登录",
        "未知状态",
    ],
};
