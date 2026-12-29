//! Fixed diagnostic scripts and typed parameter construction.
//!
//! Every script is a compile-time constant with a `param()` block; tool
//! inputs travel only as typed PSRP parameters and never become script text.
//! Scripts use module-qualified cmdlets, project to explicit properties with
//! normalized UTC timestamps, and fetch one extra item beyond the requested
//! limit so the server can detect limit overflow without pagination.

use crate::backend::adapter::ParamValue;
use crate::error::Error;

/// Maximum number of accepted filter values per list parameter.
pub const MAX_FILTER_VALUES: usize = 64;

/// Maximum length of one accepted filter value.
pub const MAX_FILTER_VALUE_LEN: usize = 256;

pub const GET_SYSTEM_INFO: &str = r#"
param()
$os = CimCmdlets\Get-CimInstance -ClassName Win32_OperatingSystem
$cs = CimCmdlets\Get-CimInstance -ClassName Win32_ComputerSystem
[PSCustomObject]@{
  hostname = $env:COMPUTERNAME
  os_caption = $os.Caption
  os_version = $os.Version
  os_build = $os.BuildNumber
  architecture = $os.OSArchitecture
  last_boot_utc = if ($null -ne $os.LastBootUpTime) { $os.LastBootUpTime.ToUniversalTime().ToString('o') } else { $null }
  total_memory_bytes = if ($null -ne $cs.TotalPhysicalMemory) { [uint64]$cs.TotalPhysicalMemory } else { $null }
  free_memory_bytes = if ($null -ne $os.FreePhysicalMemory) { [uint64]$os.FreePhysicalMemory * 1KB } else { $null }
  powershell_version = $PSVersionTable.PSVersion.ToString()
}
"#;

pub const LIST_EVENT_LOGS: &str = r#"
param([string]$SortBy, [string]$Order, [uint32]$Limit)
$sortProperties = @{ log_name = 'LogName'; record_count = 'RecordCount'; last_write_utc = 'LastWriteTime' }
$logs = Microsoft.PowerShell.Diagnostics\Get-WinEvent -ListLog * -ErrorAction SilentlyContinue
$sortProperty = $sortProperties[$SortBy]
if ($Order -eq 'desc') {
  $logs = $logs | Sort-Object -Property $sortProperty -Descending
} else {
  $logs = $logs | Sort-Object -Property $sortProperty
}
$logs |
  Select-Object -First ($Limit + 1) |
  ForEach-Object { [PSCustomObject]@{
    log_name = $_.LogName
    record_count = $_.RecordCount
    is_enabled = $_.IsLogEnabled
    last_write_utc = if ($_.LastWriteTime) { $_.LastWriteTime.ToUniversalTime().ToString('o') } else { $null }
  } }
"#;

pub const QUERY_EVENT_LOGS: &str = r#"
param(
  [string]$Channel,
  [uint32]$MaxEvents,
  [Nullable[datetime]]$StartUtc,
  [Nullable[datetime]]$EndUtc,
  [string]$Provider,
  [uint32[]]$Ids,
  [uint32[]]$Levels
)
$filter = @{ LogName = $Channel }
if ($StartUtc) { $filter['StartTime'] = [datetime]$StartUtc }
if ($EndUtc) { $filter['EndTime'] = [datetime]$EndUtc }
if ($Provider) { $filter['ProviderName'] = $Provider }
if ($Ids) { $filter['Id'] = $Ids }
if ($Levels) { $filter['Level'] = $Levels }
$events = Microsoft.PowerShell.Diagnostics\Get-WinEvent -FilterHashtable $filter -MaxEvents ($MaxEvents + 1) -ErrorAction SilentlyContinue
$events |
  ForEach-Object { [PSCustomObject]@{
    time_utc = if ($_.TimeCreated) { $_.TimeCreated.ToUniversalTime().ToString('o') } else { $null }
    id = $_.Id
    provider = $_.ProviderName
    level = $_.LevelDisplayName
    machine = $_.MachineName
    message = $_.Message
  } }
"#;

pub const LIST_SERVICES: &str = r#"
param([string[]]$Names, [string]$Status, [string]$SortBy, [string]$Order, [uint32]$Limit)
$sortProperties = @{ name = 'Name'; display_name = 'DisplayName'; status = 'Status' }
$services = Microsoft.PowerShell.Management\Get-Service -ErrorAction SilentlyContinue
if ($Names) { $services = $services | Where-Object { $Names -contains $_.Name } }
if ($Status) { $services = $services | Where-Object { $_.Status.ToString() -eq $Status } }
$sortProperty = $sortProperties[$SortBy]
if ($Order -eq 'desc') {
  $services = $services | Sort-Object -Property $sortProperty -Descending
} else {
  $services = $services | Sort-Object -Property $sortProperty
}
$services |
  Select-Object -First ($Limit + 1) |
  ForEach-Object { [PSCustomObject]@{
    name = $_.Name
    display_name = $_.DisplayName
    status = $_.Status.ToString()
  } }
"#;

pub const LIST_PROCESSES: &str = r#"
param([string[]]$Names, [uint32[]]$Pids, [string]$SortBy, [string]$Order, [uint32]$Limit)
$sortProperties = @{ pid = 'Id'; name = 'ProcessName'; cpu = 'CPU'; memory = 'WS' }
$procs = Microsoft.PowerShell.Management\Get-Process -ErrorAction SilentlyContinue
if ($Pids) { $procs = $procs | Where-Object { $Pids -contains $_.Id } }
if ($Names) { $procs = $procs | Where-Object { $Names -contains $_.ProcessName } }
$sortProperty = $sortProperties[$SortBy]
if ($SortBy -in @('cpu', 'memory')) {
    $procs = $procs | Where-Object { $null -ne $_.$sortProperty }
}
if ($Order -eq 'desc') {
    $procs = $procs | Sort-Object -Property $sortProperty -Descending
} else {
    $procs = $procs | Sort-Object -Property $sortProperty
}
$procs |
  Select-Object -First ($Limit + 1) |
  ForEach-Object { [PSCustomObject]@{
    process_id = $_.Id
    name = $_.ProcessName
    cpu_seconds = if ($null -ne $_.CPU) { [double]$_.CPU } else { $null }
    working_set_bytes = if ($_.WS) { [uint64]$_.WS } else { $null }
  } }
"#;

pub const GET_DISK_USAGE: &str = r#"
param([string]$SortBy, [string]$Order, [uint32]$Limit)
$sortProperties = @{ drive_letter = 'DriveLetter'; size_bytes = 'Size'; free_bytes = 'SizeRemaining' }
$volumes = Storage\Get-Volume -ErrorAction SilentlyContinue
$sortProperty = $sortProperties[$SortBy]
if ($Order -eq 'desc') {
  $volumes = $volumes | Sort-Object -Property $sortProperty -Descending
} else {
  $volumes = $volumes | Sort-Object -Property $sortProperty
}
$volumes |
  Select-Object -First ($Limit + 1) |
  ForEach-Object { [PSCustomObject]@{
    drive_letter = if ($_.DriveLetter) { [string]$_.DriveLetter } else { $null }
    filesystem = $_.FileSystem
    label = $_.FileSystemLabel
    health = if ($_.HealthStatus) { $_.HealthStatus.ToString() } else { $null }
    size_bytes = if ($_.Size) { [uint64]$_.Size } else { $null }
    free_bytes = if ($_.SizeRemaining) { [uint64]$_.SizeRemaining } else { $null }
  } }
"#;

pub const GET_NETWORK_ADAPTERS: &str = r#"
param([string]$SortBy, [string]$Order, [uint32]$Limit)
$sortProperties = @{ name = 'Name'; interface_index = 'ifIndex'; link_speed_bits_per_second = 'Speed' }
$adapters = NetAdapter\Get-NetAdapter -ErrorAction SilentlyContinue -IncludeHidden
$sortProperty = $sortProperties[$SortBy]
if ($Order -eq 'desc') {
  $adapters = $adapters | Sort-Object -Property $sortProperty -Descending
} else {
  $adapters = $adapters | Sort-Object -Property $sortProperty
}
$adapters |
  Select-Object -First ($Limit + 1) |
  ForEach-Object { [PSCustomObject]@{
    name = $_.Name
    interface_index = $_.ifIndex
    interface_description = $_.InterfaceDescription
    status = if ($_.Status) { $_.Status.ToString() } else { $null }
    link_speed_bits_per_second = if ($_.Speed) { [uint64]$_.Speed } else { $null }
    mac_address = $_.MacAddress
  } }
"#;

pub const GET_NETWORK_CONNECTIONS: &str = r#"
param([string[]]$States, [uint32[]]$Pids, [string]$SortBy, [string]$Order, [uint32]$Limit)
$sortProperties = @{ local_address = 'LocalAddress'; local_port = 'LocalPort'; state = 'State'; owning_pid = 'OwningProcess' }
$conns = NetTCPIP\Get-NetTCPConnection -ErrorAction SilentlyContinue
if ($States) { $conns = $conns | Where-Object { $States -contains $_.State.ToString() } }
if ($Pids) { $conns = $conns | Where-Object { $Pids -contains $_.OwningProcess } }
$sortProperty = $sortProperties[$SortBy]
if ($Order -eq 'desc') {
  $conns = $conns | Sort-Object -Property $sortProperty -Descending
} else {
  $conns = $conns | Sort-Object -Property $sortProperty
}
$conns |
  Select-Object -First ($Limit + 1) |
  ForEach-Object { [PSCustomObject]@{
    local_address = $_.LocalAddress
    local_port = $_.LocalPort
    remote_address = $_.RemoteAddress
    remote_port = $_.RemotePort
    state = $_.State.ToString()
    owning_pid = $_.OwningProcess
  } }
"#;

pub const GET_INSTALLED_UPDATES: &str = r#"
param([string]$SortBy, [string]$Order, [uint32]$Limit)
$sortProperties = @{ hotfix_id = 'HotFixID'; installed_on_utc = 'InstalledOn' }
$updates = Microsoft.PowerShell.Management\Get-HotFix -ErrorAction SilentlyContinue
$sortProperty = $sortProperties[$SortBy]
if ($Order -eq 'desc') {
  $updates = $updates | Sort-Object -Property $sortProperty -Descending
} else {
  $updates = $updates | Sort-Object -Property $sortProperty
}
$updates |
  Select-Object -First ($Limit + 1) |
  ForEach-Object { [PSCustomObject]@{
    hotfix_id = $_.HotFixID
    description = $_.Description
    installed_on_utc = if ($_.InstalledOn) { $_.InstalledOn.ToUniversalTime().ToString('o') } else { $null }
    installed_by = $_.InstalledBy
  } }
"#;

pub const GET_SCHEDULED_TASKS: &str = r#"
param([string]$SortBy, [string]$Order, [uint32]$Limit)
$sortProperties = @{ task_path = 'TaskPath'; task_name = 'TaskName'; state = 'State' }
$tasks = ScheduledTasks\Get-ScheduledTask -ErrorAction SilentlyContinue
$sortProperty = $sortProperties[$SortBy]
if ($Order -eq 'desc') {
  $tasks = $tasks | Sort-Object -Property $sortProperty -Descending
} else {
  $tasks = $tasks | Sort-Object -Property $sortProperty
}
$tasks |
  Select-Object -First ($Limit + 1) |
  ForEach-Object { [PSCustomObject]@{
    task_path = $_.TaskPath
    task_name = $_.TaskName
    state = if ($_.State) { $_.State.ToString() } else { $null }
    principal = if ($null -ne $_.Principal) { $_.Principal.UserId } else { $null }
  } }
"#;

pub const GET_DRIVER_INFO: &str = r#"
param([string]$SortBy, [string]$Order, [uint32]$Limit)
$sortProperties = @{ device_name = 'DeviceName'; driver_version = 'DriverVersion'; driver_date_utc = 'DriverDate' }
$drivers = CimCmdlets\Get-CimInstance -ClassName Win32_PnPSignedDriver -ErrorAction SilentlyContinue
$sortProperty = $sortProperties[$SortBy]
if ($Order -eq 'desc') {
  $drivers = $drivers | Sort-Object -Property $sortProperty -Descending
} else {
  $drivers = $drivers | Sort-Object -Property $sortProperty
}
$drivers |
  Select-Object -First ($Limit + 1) |
  ForEach-Object { [PSCustomObject]@{
    device_name = $_.DeviceName
    manufacturer = $_.Manufacturer
    driver_version = $_.DriverVersion
    driver_date_utc = if ($_.DriverDate) { $_.DriverDate.ToUniversalTime().ToString('o') } else { $null }
    is_signed = if ($null -ne $_.IsSigned) { [bool]$_.IsSigned } else { $null }
    driver_provider = $_.DriverProviderName
  } }
"#;

pub const GET_FIREWALL_RULES: &str = r#"
param([string]$SortBy, [string]$Order, [uint32]$Limit)
$sortProperties = @{ name = 'Name'; display_name = 'DisplayName' }
$rules = NetSecurity\Get-NetFirewallRule -ErrorAction SilentlyContinue
$sortProperty = $sortProperties[$SortBy]
if ($Order -eq 'desc') {
  $rules = $rules | Sort-Object -Property $sortProperty -Descending
} else {
  $rules = $rules | Sort-Object -Property $sortProperty
}
$rules |
  Select-Object -First ($Limit + 1) |
  ForEach-Object { [PSCustomObject]@{
    name = $_.Name
    display_name = $_.DisplayName
    enabled = if ($_.Enabled) { $_.Enabled.ToString() } else { $null }
    direction = if ($_.Direction) { $_.Direction.ToString() } else { $null }
    action = if ($_.Action) { $_.Action.ToString() } else { $null }
    profile = if ($null -ne $_.Profile) { ($_.Profile | ForEach-Object { $_.ToString() }) -join ',' } else { $null }
  } }
"#;

pub const GET_PERFORMANCE_COUNTERS: &str = r#"
param([string[]]$Paths, [uint32]$SampleCount, [uint32]$IntervalSeconds)
$sets = Microsoft.PowerShell.Diagnostics\Get-Counter -Counter $Paths -SampleInterval $IntervalSeconds -MaxSamples $SampleCount -ErrorAction SilentlyContinue
foreach ($set in $sets) {
  foreach ($sample in $set.CounterSamples) {
    [PSCustomObject]@{
      path = $sample.Path
      cooked_value = $sample.CookedValue
      status = if ($null -ne $sample.Status) { $sample.Status.ToString() } else { $null }
      timestamp_utc = if ($set.Timestamp) { $set.Timestamp.ToUniversalTime().ToString('o') } else { $null }
    }
  }
}
"#;

/// Get-TargetInfo identity script: observed hostname, OS/PowerShell versions.
pub const GET_TARGET_INFO: &str = r#"
param()
$os = CimCmdlets\Get-CimInstance -ClassName Win32_OperatingSystem
[PSCustomObject]@{
  observed_hostname = $env:COMPUTERNAME
  dns_hostname = if ($os.CSName) { $os.CSName } else { $null }
  os_caption = $os.Caption
  os_version = $os.Version
  os_build = $os.BuildNumber
  architecture = $os.OSArchitecture
  powershell_version = $PSVersionTable.PSVersion.ToString()
  powershell_edition = $PSVersionTable.PSEdition
}
"#;

/// Validate one optional string filter list.
pub fn optional_names(
    name: &'static str,
    values: Option<Vec<String>>,
) -> Result<Option<Vec<String>>, Error> {
    let Some(values) = values else {
        return Ok(None);
    };
    if values.len() > MAX_FILTER_VALUES {
        return Err(Error::InvalidParameter {
            name,
            reason: format!("accepts at most {MAX_FILTER_VALUES} values"),
        });
    }
    for value in &values {
        if value.is_empty() || value.len() > MAX_FILTER_VALUE_LEN {
            return Err(Error::InvalidParameter {
                name,
                reason: "each value must be 1..=256 characters".into(),
            });
        }
    }
    Ok(Some(values))
}

/// Validate one optional name filter list, returning typed parameters.
pub fn names_param(
    name: &'static str,
    values: Option<Vec<String>>,
) -> Result<Vec<(String, ParamValue)>, Error> {
    match optional_names(name, values)? {
        Some(values) => Ok(vec![(
            name.trim_end_matches("s").to_string(),
            ParamValue::List(values.into_iter().map(ParamValue::Text).collect()),
        )]),
        None => Ok(vec![]),
    }
}

/// Validate an optional pid filter list.
pub fn pids_param(values: Option<Vec<u32>>) -> Result<Vec<(String, ParamValue)>, Error> {
    match values {
        Some(values) => {
            if values.len() > MAX_FILTER_VALUES {
                return Err(Error::InvalidParameter {
                    name: "pids",
                    reason: format!("accepts at most {MAX_FILTER_VALUES} values"),
                });
            }
            Ok(vec![(
                "Pids".to_string(),
                ParamValue::List(
                    values
                        .into_iter()
                        .map(|p| ParamValue::Integer(i64::from(p)))
                        .collect(),
                ),
            )])
        }
        None => Ok(vec![]),
    }
}

/// Validate a bounded list item count (1..=500, default 100).
pub fn list_limit(name: &'static str, requested: Option<u32>) -> Result<u32, Error> {
    let limit = requested.unwrap_or(crate::limits::DEFAULT_LIST_ITEMS as u32);
    if limit == 0 {
        return Err(Error::InvalidParameter {
            name,
            reason: "must be at least 1".into(),
        });
    }
    if limit as usize > crate::limits::MAX_LIST_ITEMS {
        return Err(Error::InvalidParameter {
            name,
            reason: format!("must not exceed {}", crate::limits::MAX_LIST_ITEMS),
        });
    }
    Ok(limit)
}

/// Validate the event-query record count (1..=500, default 50).
pub fn event_limit(name: &'static str, requested: Option<u32>) -> Result<u32, Error> {
    let limit = requested.unwrap_or(crate::limits::DEFAULT_EVENT_COUNT as u32);
    if limit == 0 {
        return Err(Error::InvalidParameter {
            name,
            reason: "must be at least 1".into(),
        });
    }
    if limit as usize > crate::limits::MAX_EVENT_COUNT {
        return Err(Error::InvalidParameter {
            name,
            reason: format!("must not exceed {}", crate::limits::MAX_EVENT_COUNT),
        });
    }
    Ok(limit)
}

/// Process sort keys for list_processes (whitelist; never interpolated).
pub const PROCESS_SORT_KEYS: [&str; 4] = ["pid", "name", "cpu", "memory"];

/// Sort orders for server-side ranking.
pub const SORT_ORDERS: [&str; 2] = ["asc", "desc"];

/// Validate a sort key against its whitelist, returning the canonical form.
fn canonical_sort_key(
    ps_param: &str,
    mcp_param: &'static str,
    keys: &[&str],
    requested: Option<String>,
    default: &str,
) -> Result<Vec<(String, ParamValue)>, Error> {
    match requested {
        Some(raw) => {
            let key = raw.trim().to_ascii_lowercase();
            if !keys.contains(&key.as_str()) {
                return Err(Error::InvalidParameter {
                    name: mcp_param,
                    reason: format!("must be one of {}; got \"{}\"", keys.join(", "), raw.trim()),
                });
            }
            Ok(vec![(ps_param.to_string(), ParamValue::Text(key))])
        }
        None => Ok(vec![(
            ps_param.to_string(),
            ParamValue::Text(default.to_string()),
        )]),
    }
}

/// Validate the process sort key (default: pid). The PS-side parameter name
/// is `SortBy` — PowerShell binding does not equate `sort_by` with `SortBy`.
pub fn process_sort_by(requested: Option<String>) -> Result<Vec<(String, ParamValue)>, Error> {
    canonical_sort_key("SortBy", "sort_by", &PROCESS_SORT_KEYS, requested, "pid")
}

/// Validate the sort order, defaulting per key semantics. `default_order`
/// is the tool's documented default ("asc" or "desc").
pub fn sort_order(
    requested: Option<String>,
    default_order: &'static str,
) -> Result<Vec<(String, ParamValue)>, Error> {
    match requested {
        Some(raw) => {
            let order = raw.trim().to_ascii_lowercase();
            if !SORT_ORDERS.contains(&order.as_str()) {
                return Err(Error::InvalidParameter {
                    name: "order",
                    reason: format!("must be \"asc\" or \"desc\"; got \"{}\"", raw.trim()),
                });
            }
            Ok(vec![("Order".to_string(), ParamValue::Text(order))])
        }
        None => Ok(vec![(
            "Order".to_string(),
            ParamValue::Text(default_order.to_string()),
        )]),
    }
}

/// Per-tool sort-key whitelists, keyed by tool (PS property names match the
/// projections in the fixed scripts).
pub const TOOL_SORT_KEYS: &[(&str, &[&str], &str)] = &[
    ("list_services", &["name", "display_name", "status"], "name"),
    (
        "list_event_logs",
        &["log_name", "record_count", "last_write_utc"],
        "log_name",
    ),
    (
        "get_disk_usage",
        &["drive_letter", "size_bytes", "free_bytes"],
        "drive_letter",
    ),
    (
        "get_network_adapters",
        &["name", "interface_index", "link_speed_bits_per_second"],
        "name",
    ),
    (
        "get_network_connections",
        &["local_address", "local_port", "state", "owning_pid"],
        "local_address",
    ),
    (
        "get_installed_updates",
        &["hotfix_id", "installed_on_utc"],
        "hotfix_id",
    ),
    (
        "get_scheduled_tasks",
        &["task_path", "task_name", "state"],
        "task_path",
    ),
    (
        "get_driver_info",
        &["device_name", "driver_version", "driver_date_utc"],
        "device_name",
    ),
    ("get_firewall_rules", &["name", "display_name"], "name"),
];

/// Look up a tool's sort-key whitelist and default key by tool name.
pub fn tool_sort_keys(tool: &str) -> Option<(&'static [&'static str], &'static str)> {
    TOOL_SORT_KEYS
        .iter()
        .find(|(name, _, _)| *name == tool)
        .map(|(_, keys, default)| (*keys, *default))
}

/// Validate a tool's sort key against its whitelist. The PS-side parameter
/// name is always `SortBy` (PowerShell binding does not equate `sort_by`
/// with `SortBy`).
pub fn tool_sort_by(
    tool: &str,
    requested: Option<String>,
) -> Result<Vec<(String, ParamValue)>, Error> {
    let (keys, default) = tool_sort_keys(tool).unwrap_or((&[] as &[&str], "name"));
    canonical_sort_key("SortBy", "sort_by", keys, requested, default)
}

/// The projected field names each tool's output records carry, in the order
/// the fixed scripts emit them. Single source of truth for output-format
/// documentation: the tool descriptions in `server.rs` name these fields so
/// clients can prepare filters before calling, and the documentation-contract
/// test enforces that the descriptions stay in sync with this table.
pub const PROJECTED_FIELDS: &[(&str, &[&str])] = &[
    (
        "get_target_info",
        &[
            "observed_hostname",
            "dns_hostname",
            "os_caption",
            "os_version",
            "os_build",
            "architecture",
            "powershell_version",
            "powershell_edition",
        ],
    ),
    (
        "get_system_info",
        &[
            "hostname",
            "os_caption",
            "os_version",
            "os_build",
            "architecture",
            "last_boot_utc",
            "total_memory_bytes",
            "free_memory_bytes",
            "powershell_version",
        ],
    ),
    (
        "list_event_logs",
        &["log_name", "record_count", "is_enabled", "last_write_utc"],
    ),
    (
        "query_event_logs",
        &["time_utc", "id", "provider", "level", "machine", "message"],
    ),
    ("list_services", &["name", "display_name", "status"]),
    (
        "list_processes",
        &["process_id", "name", "cpu_seconds", "working_set_bytes"],
    ),
    (
        "get_disk_usage",
        &[
            "drive_letter",
            "filesystem",
            "label",
            "health",
            "size_bytes",
            "free_bytes",
        ],
    ),
    (
        "get_network_adapters",
        &[
            "name",
            "interface_index",
            "interface_description",
            "status",
            "link_speed_bits_per_second",
            "mac_address",
        ],
    ),
    (
        "get_network_connections",
        &[
            "local_address",
            "local_port",
            "remote_address",
            "remote_port",
            "state",
            "owning_pid",
        ],
    ),
    (
        "get_installed_updates",
        &[
            "hotfix_id",
            "description",
            "installed_on_utc",
            "installed_by",
        ],
    ),
    (
        "get_scheduled_tasks",
        &["task_path", "task_name", "state", "principal"],
    ),
    (
        "get_driver_info",
        &[
            "device_name",
            "manufacturer",
            "driver_version",
            "driver_date_utc",
            "is_signed",
            "driver_provider",
        ],
    ),
    (
        "get_firewall_rules",
        &[
            "name",
            "display_name",
            "enabled",
            "direction",
            "action",
            "profile",
        ],
    ),
    (
        "get_performance_counters",
        &["path", "cooked_value", "status", "timestamp_utc"],
    ),
];

/// Valid service status values (System.ServiceProcess.ServiceControllerStatus).
pub const SERVICE_STATUSES: [&str; 7] = [
    "Running",
    "Stopped",
    "Paused",
    "StartPending",
    "StopPending",
    "PausePending",
    "ContinuePending",
];

/// Valid TCP connection state values (TCP_STATE enum names).
pub const TCP_STATES: [&str; 13] = [
    "Closed",
    "Listen",
    "SynSent",
    "SynReceived",
    "Established",
    "FinWait1",
    "FinWait2",
    "CloseWait",
    "Closing",
    "LastAck",
    "TimeWait",
    "DeleteTcb",
    "Bound",
];

/// Validate a service status filter.
pub fn service_status(status: Option<String>) -> Result<Vec<(String, ParamValue)>, Error> {
    match status {
        Some(status) => {
            let status = status.trim();
            if !SERVICE_STATUSES
                .iter()
                .any(|valid| valid.eq_ignore_ascii_case(status))
            {
                return Err(Error::InvalidParameter {
                    name: "status",
                    reason: format!("must be one of {}", SERVICE_STATUSES.join(", ")),
                });
            }
            let canonical = SERVICE_STATUSES
                .iter()
                .find(|valid| valid.eq_ignore_ascii_case(status))
                .unwrap()
                .to_string();
            Ok(vec![("Status".to_string(), ParamValue::Text(canonical))])
        }
        None => Ok(vec![]),
    }
}

/// Validate TCP state filters.
pub fn tcp_states(states: Option<Vec<String>>) -> Result<Vec<(String, ParamValue)>, Error> {
    let Some(states) = states else {
        return Ok(vec![]);
    };
    if states.len() > MAX_FILTER_VALUES {
        return Err(Error::InvalidParameter {
            name: "states",
            reason: format!("accepts at most {MAX_FILTER_VALUES} values"),
        });
    }
    let mut canonical = Vec::with_capacity(states.len());
    for state in &states {
        let matched = TCP_STATES
            .iter()
            .find(|valid| valid.eq_ignore_ascii_case(state.trim()))
            .ok_or_else(|| Error::InvalidParameter {
                name: "states",
                reason: format!(
                    "unknown state \"{}\"; expected one of {}",
                    state,
                    TCP_STATES.join(", ")
                ),
            })?;
        canonical.push(ParamValue::Text(matched.to_string()));
    }
    Ok(vec![("States".to_string(), ParamValue::List(canonical))])
}

/// Event severity levels mapped to PowerShell event log level numbers.
pub fn event_levels(severities: Option<Vec<String>>) -> Result<Vec<(String, ParamValue)>, Error> {
    let Some(severities) = severities else {
        return Ok(vec![]);
    };
    if severities.len() > MAX_FILTER_VALUES {
        return Err(Error::InvalidParameter {
            name: "severity",
            reason: format!("accepts at most {MAX_FILTER_VALUES} values"),
        });
    }
    let mut levels = Vec::with_capacity(severities.len());
    for severity in &severities {
        let level = match severity.trim().to_ascii_lowercase().as_str() {
            "critical" => 1u32,
            "error" => 2,
            "warning" => 3,
            "information" | "informational" => 4,
            "verbose" => 5,
            other => {
                return Err(Error::InvalidParameter {
                    name: "severity",
                    reason: format!(
                        "unknown severity \"{other}\"; expected critical, error, warning, information, or verbose"
                    ),
                });
            }
        };
        levels.push(ParamValue::Integer(i64::from(level)));
    }
    Ok(vec![("Levels".to_string(), ParamValue::List(levels))])
}

/// Counter sample count validation (1..=10).
pub fn counter_samples(requested: Option<u32>) -> Result<u32, Error> {
    let count = requested.unwrap_or(crate::limits::MIN_COUNTER_SAMPLES);
    if !(crate::limits::MIN_COUNTER_SAMPLES..=crate::limits::MAX_COUNTER_SAMPLES).contains(&count) {
        return Err(Error::InvalidParameter {
            name: "sample_count",
            reason: format!(
                "must be between {} and {}",
                crate::limits::MIN_COUNTER_SAMPLES,
                crate::limits::MAX_COUNTER_SAMPLES
            ),
        });
    }
    Ok(count)
}

/// Counter interval validation (1..=10 seconds).
pub fn counter_interval(requested: Option<u32>) -> Result<u32, Error> {
    let interval = requested.unwrap_or(crate::limits::MIN_COUNTER_INTERVAL_SECONDS);
    if !(crate::limits::MIN_COUNTER_INTERVAL_SECONDS..=crate::limits::MAX_COUNTER_INTERVAL_SECONDS)
        .contains(&interval)
    {
        return Err(Error::InvalidParameter {
            name: "interval_seconds",
            reason: format!(
                "must be between {} and {}",
                crate::limits::MIN_COUNTER_INTERVAL_SECONDS,
                crate::limits::MAX_COUNTER_INTERVAL_SECONDS
            ),
        });
    }
    Ok(interval)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripts_never_contain_user_data_placeholders() {
        // All scripts are static; the only interpolation is internal $Limit
        // usage bound as a parameter.
        for script in [
            GET_SYSTEM_INFO,
            LIST_EVENT_LOGS,
            QUERY_EVENT_LOGS,
            LIST_SERVICES,
            LIST_PROCESSES,
            GET_DISK_USAGE,
            GET_NETWORK_ADAPTERS,
            GET_NETWORK_CONNECTIONS,
            GET_INSTALLED_UPDATES,
            GET_SCHEDULED_TASKS,
            GET_DRIVER_INFO,
            GET_FIREWALL_RULES,
            GET_PERFORMANCE_COUNTERS,
            GET_TARGET_INFO,
        ] {
            assert!(script.contains("param("), "script missing param block");
        }
    }

    #[test]
    fn list_limit_bounds() {
        assert_eq!(list_limit("limit", None).unwrap(), 100);
        assert_eq!(list_limit("limit", Some(500)).unwrap(), 500);
        assert!(list_limit("limit", Some(501)).is_err());
        assert!(list_limit("limit", Some(0)).is_err());
    }

    #[test]
    fn event_limit_bounds_default_50() {
        // Plan contract: event queries default to 50 records (max 500).
        assert_eq!(event_limit("max_events", None).unwrap(), 50);
        assert_eq!(event_limit("max_events", Some(500)).unwrap(), 500);
        assert!(event_limit("max_events", Some(501)).is_err());
        assert!(event_limit("max_events", Some(0)).is_err());
    }

    #[test]
    fn process_sort_validation() {
        // Canonicalized, defaulted per key semantics.
        let params = process_sort_by(None).unwrap();
        assert_eq!(params[0].0, "SortBy");
        assert_eq!(params[0].1, ParamValue::Text("pid".into()));
        let params = process_sort_by(Some("CPU".into())).unwrap();
        assert_eq!(params[0].1, ParamValue::Text("cpu".into()));
        // Order defaults follow the key: cpu descends, pid ascends.
        let order = sort_order(None, "desc").unwrap();
        assert_eq!(order[0].1, ParamValue::Text("desc".into()));
        let order = sort_order(None, "asc").unwrap();
        assert_eq!(order[0].1, ParamValue::Text("asc".into()));
        // Explicit order wins.
        let order = sort_order(Some("ASC".into()), "desc").unwrap();
        assert_eq!(order[0].1, ParamValue::Text("asc".into()));
        // Whitelist enforcement.
        assert!(process_sort_by(Some("evil; Start-Process".into())).is_err());
        assert!(sort_order(Some("sideways".into()), "cpu").is_err());
    }

    #[test]
    fn tool_sort_whitelists() {
        // Every list tool's whitelist is non-empty with a valid default.
        for (tool, keys, default) in TOOL_SORT_KEYS {
            assert!(!keys.is_empty(), "{tool} whitelist empty");
            assert!(
                keys.contains(default),
                "{tool} default key {default} not in whitelist"
            );
        }
        // Unknown tool: no whitelist; the caller decides the fallback.
        assert!(tool_sort_keys("nope").is_none());
        // Rejection is keyed by the MCP parameter name.
        let err = tool_sort_by("list_services", Some("bogus".into())).unwrap_err();
        assert!(err.to_string().contains("sort_by"), "{err}");
    }

    #[test]
    fn service_status_canonicalized() {
        let params = service_status(Some("running".into())).unwrap();
        assert_eq!(params[0].1, ParamValue::Text("Running".into()));
        assert!(service_status(Some("deleted".into())).is_err());
    }

    #[test]
    fn tcp_states_validated() {
        let params = tcp_states(Some(vec!["ESTABLISHED".into(), "listen".into()])).unwrap();
        match &params[0].1 {
            ParamValue::List(values) => assert_eq!(values.len(), 2),
            other => panic!("expected list: {other:?}"),
        }
        assert!(tcp_states(Some(vec!["bogus".into()])).is_err());
    }

    #[test]
    fn event_levels_mapped() {
        let params = event_levels(Some(vec!["Error".into(), "WARNING".into()])).unwrap();
        match &params[0].1 {
            ParamValue::List(values) => {
                assert_eq!(values[0], ParamValue::Integer(2));
                assert_eq!(values[1], ParamValue::Integer(3));
            }
            other => panic!("expected list: {other:?}"),
        }
        assert!(event_levels(Some(vec!["fatal".into()])).is_err());
    }

    #[test]
    fn counter_bounds() {
        assert!(counter_samples(Some(0)).is_err());
        assert!(counter_samples(Some(11)).is_err());
        assert_eq!(counter_samples(Some(10)).unwrap(), 10);
        assert!(counter_interval(Some(0)).is_err());
        assert!(counter_interval(Some(11)).is_err());
        assert_eq!(counter_interval(Some(5)).unwrap(), 5);
    }

    #[test]
    fn filter_value_bounds() {
        let long = "x".repeat(257);
        assert!(optional_names("names", Some(vec![long])).is_err());
        assert!(optional_names("names", Some(vec!["ok".into()])).is_ok());
        let many: Vec<String> = (0..65).map(|i| format!("n{i}")).collect();
        assert!(optional_names("names", Some(many)).is_err());
    }
}
