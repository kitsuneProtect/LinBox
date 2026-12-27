import {
  SPOOFING_BROWSER_PROFILES,
  resolveSpoofingBrowserPlatform,
  resolveSpoofingBrowserProfile,
  type SpoofingOsPresetId,
} from "@sandbox/shared";

export type CompatTone = "info" | "warning" | "error" | "locked" | "forced";

export interface CompatInfo {
  tone?: CompatTone;
  /** Field cannot be edited in the current form state. */
  locked?: boolean;
  /** Value that must be forced into the field (used for priority settings). */
  force?: string | boolean;
  /** Allowed values for choice fields (key cycling skips others). */
  allowedValues?: readonly string[];
  reason?: string;
}

export interface CompatSnapshot {
  isEdit: boolean;
  /** Edit form: the box already has an enabled encrypted container. */
  existingEncryptionEnabled: boolean;
  isolationBackend: string;
  encryptionEnabled: boolean;
  rootProtection: boolean;
  autoLock: boolean;
  encryptSnapshots: boolean;
  wayland: boolean;
  x11: boolean;
  audio: boolean;
  gpu: boolean;
  dbus: boolean;
  nestedWayland: boolean;
  clipboard: string;
  pulseOnly: boolean;
  dbusFilter: boolean;
  protect: boolean;
  netMode: string;
  netBackend: string;
  proxy: string;
  proxyMode: string;
  dnsEnabled: boolean;
  dnsMode: string;
  dnsAllow: string;
  dnsDeny: string;
  dnsServers: string;
  rules: string;
  ports: string;
  staticIp: string;
  staticMac: string;
  incoming: string;
  seccomp: boolean;
  seccompMode: string;
  landlock: boolean;
  landlockMode: string;
  landlockAllow: string;
  spoofEnabled: boolean;
  spoof: Record<string, string | boolean>;
  filesystemMode: string;
  packageInstall: boolean;
  antiFingerprint: boolean;
  fpMachineId: boolean;
  vmMemory: string;
  limitsMemory: string;
}

export const SPOOF_GROUP_FIELDS: Readonly<Record<string, readonly string[]>> = {
  cpu: ["sp_cpu_brand", "sp_cpu_vendor", "sp_cpu_cores", "sp_cpu_threads", "sp_cpu_mhz", "sp_cpu_rdtsc"],
  memory: [
    "sp_memory_totalMb", "sp_memory_type", "sp_memory_speedMhz", "sp_memory_modules",
    "sp_memory_manufacturer", "sp_memory_partNumber", "sp_memory_serial", "sp_memory_formFactor",
  ],
  dmi: [
    "sp_dmi_sysVendor", "sp_dmi_product", "sp_dmi_serial", "sp_dmi_uuid",
    "sp_dmi_boardVendor", "sp_dmi_boardName", "sp_dmi_boardSerial", "sp_dmi_chassisType",
    "sp_dmi_biosVendor", "sp_dmi_biosVersion", "sp_dmi_biosDate",
  ],
  disks: [
    "sp_disks_model", "sp_disks_serial", "sp_disks_wwn", "sp_disks_sizeGb",
    "sp_disks_rotational", "sp_disks_volumeUuid", "sp_disks_volumeLabel",
  ],
  gpu: ["sp_gpu_mode", "sp_gpu_model", "sp_gpu_vendorId", "sp_gpu_deviceId", "sp_gpu_vramMb"],
  network: ["sp_network_iface", "sp_network_type", "sp_network_speedMb", "sp_network_mtu"],
  monitors: [
    "sp_monitors_make", "sp_monitors_model", "sp_monitors_serial", "sp_monitors_width",
    "sp_monitors_height", "sp_monitors_refresh", "sp_monitors_scale", "sp_monitors_widthMm",
    "sp_monitors_heightMm",
  ],
  input: ["sp_input_keyboard", "sp_input_mouse"],
  audio: ["sp_audio_card"],
  usb: [],
  pci: [],
  os: [
    "sp_os_preset", "sp_os_sysname", "sp_os_release", "sp_os_version", "sp_os_osName", "sp_os_osVersion",
    "sp_os_osId", "sp_os_timezone", "sp_os_locale", "sp_os_desktop",
  ],
  sensors: ["sp_sensors_battery", "sp_sensors_model", "sp_sensors_serial", "sp_sensors_capacity"],
  tcp: ["sp_tcp_profile", "sp_tcp_ttl", "sp_tcp_mss", "sp_tcp_timestamps", "sp_tcp_sack"],
  antiVm: ["sp_antiVm_hideHypervisor", "sp_antiVm_smbios", "sp_antiVm_diskSerial"],
  browser: ["sp_browser_profile", "sp_browser_bypass", "sp_browser_failMode", "sp_browser_blockQuic", "sp_browser_jsPatch"],
};

const SPOOF_GROUP_KEYS = Object.keys(SPOOF_GROUP_FIELDS);
const MAC_RE = /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/;

function firstPortBelow1024(raw: string): number | undefined {
  for (const part of raw.split(",")) {
    let spec = part.trim();
    if (!spec) continue;
    const slash = spec.lastIndexOf("/");
    if (slash >= 0) spec = spec.slice(0, slash);
    const at = spec.lastIndexOf("@");
    if (at >= 0) spec = spec.slice(at + 1);
    const m = /^(\d+):(\d+)$/.exec(spec);
    if (!m) continue;
    const host = Number(m[1]);
    if (host >= 1 && host < 1024) return host;
  }
  return undefined;
}

export function computeCompat(s: CompatSnapshot): Map<string, CompatInfo> {
  const out = new Map<string, CompatInfo>();
  const put = (id: string, info: CompatInfo) => {
    const prev = out.get(id);
    const merged: CompatInfo = {
      ...prev,
      ...info,
      locked: info.locked ?? prev?.locked,
      force: info.force !== undefined ? info.force : prev?.force,
      allowedValues: info.allowedValues ?? prev?.allowedValues,
      reason: info.reason ?? prev?.reason,
    };
    out.set(id, merged);
  };
  const lock = (id: string, reason: string) => put(id, { tone: "locked", locked: true, reason });
  const force = (id: string, value: string | boolean, reason: string) =>
    put(id, { tone: "forced", locked: true, force: value, reason });
  const warn = (id: string, reason: string) => {
    const prev = out.get(id);
    if (prev?.tone === "locked" || prev?.tone === "forced" || prev?.tone === "error") return;
    put(id, { tone: "warning", reason });
  };
  const err = (id: string, reason: string) => put(id, { tone: "error", locked: false, reason });
  const restrict = (id: string, allowedValues: readonly string[], reason?: string) => {
    const prev = out.get(id);
    put(id, { ...(prev ?? {}), allowedValues, reason: reason ?? prev?.reason });
  };

  const microvm = s.isolationBackend === "microvm";
  const wine = s.isolationBackend === "wine";
  const proxy = s.proxy.trim();
  const managed = s.netMode === "managed";
  const hostNet = s.netMode === "host";
  const isolatedNet = s.netMode === "isolated";
  const spoofOn = s.spoofEnabled;
  const vmMemoryMb = Number(s.vmMemory.trim());
  const limitsMemoryMb = Number(s.limitsMemory.trim());
  const spoofField = (id: string): string | boolean => s.spoof[id] ?? false;
  const spoofGroupOn = (g: string): boolean => Boolean(spoofField(`sp_${g}_enabled`));

  // Wine (WinVM): namespace stack + a per-box WINEPREFIX. Wine itself is not an
  // isolation boundary — the boundary stays the namespace backend.
  if (wine) {
    if (spoofOn) {
      warn("spoofEnabled", "Wine: LD_PRELOAD-шим не действует на Windows-приложения (спуфинг видят только unix-процессы бокса); версия Windows — через реестр");
    }
    if (s.packageInstall) {
      force("privPkg", false, "Package install не нужен в Wine-боксе (префикс отдельный)");
    }
  }

  // Isolation backend / container / GUI
  if (microvm) {
    if (s.packageInstall) {
      force("privPkg", false, "Package install доступен только в namespace (в microVM уже есть root в госте)");
    }
    force("sp_monitors_enabled", false, "microVM headless: мониторы/Wayland не пробрасываются");
    if (s.existingEncryptionEnabled) {
      force("isolationBackend", "namespace", "microVM несовместим с уже включённым шифрованным контейнером; создайте новый бокс");
    } else {
      force("encrypt", false, "microVM не поддерживает шифрованный контейнер");
    }
    force("rootProtection", false, "microVM не поддерживает контейнер/rootProtection");
    lock("autoLock", "требуется Encrypt (недоступно в microVM)");
    lock("encryptSnapshots", "требуется Encrypt (недоступно в microVM)");
    for (const id of ["wayland", "x11", "gpu", "dbus", "nestedWayland"]) {
      force(id, false, "microVM headless: GUI недоступен");
    }
    for (const id of ["protect", "clipboard", "dbusFilter", "dbusAllow", "dbusDeny"]) {
      lock(id, "microVM headless: GUI недоступен");
    }
    lock("pulseOnly", "microVM: только PulseAudio-over-TCP (audioPolicy не применяется)");
    restrict("netMode", ["isolated", "host", "managed"], "microVM: QEMU user-net + гостевой nftables/DNS");
    lock("netBackend", "microVM: QEMU user-net (backend не используется)");
    force("netBackend", "auto", "microVM: backend не используется");
    if (s.audio) {
      warn("audio", "audio в microVM — PulseAudio-over-TCP через 10.0.2.2 (нужен pipewire-pulse на хосте)");
    }
    if (isolatedNet) {
      lock("proxy", "сеть isolated: proxy не используется");
      force("proxyMode", "off", "сеть isolated: proxy не используется");
      lock("proxyMode", "сеть isolated: proxy не используется");
      lock("ports", "сеть isolated: порты не используются");
      lock("staticMac", "сеть isolated: NIC отсутствует");
      lock("rules", "сеть isolated: правила не применяются");
      lock("dnsEnabled", "сеть isolated: DNS не используется");
      lock("dnsMode", "сеть isolated: DNS не используется");
      lock("dnsAllow", "сеть isolated: DNS не используется");
      lock("dnsDeny", "сеть isolated: DNS не используется");
      lock("dnsServers", "сеть isolated: DNS не используется");
      lock("incoming", "сеть isolated: входящие соединения недоступны");
      force("incoming", "deny", "сеть isolated: входящие соединения недоступны");
      lock("audio", "isolated: без NIC нет доступа к аудио-мосту 10.0.2.2");
      if (spoofOn) warn("sp_network_enabled", "в isolated показывается только lo");
    } else {
      if (!proxy) {
        force("proxyMode", "off", "сначала укажите Proxy URL");
        lock("proxyMode", "сначала укажите Proxy URL");
      } else {
        restrict("proxyMode", ["off", "env", "transparent", "both"], "microVM: env/transparent/both через гостевой relay");
        warn("proxy", "прокси: URL должен быть доступен из гостя (хост — 10.0.2.2; localhost переписывается на 10.0.2.2)");
      }
      const rawStaticIp = s.staticIp.trim();
      if (rawStaticIp && !/^10\.0\.2\.(\d{1,3})(\/24)?$/.test(rawStaticIp)) {
        err("staticIp", "microVM: staticIp — адрес из 10.0.2.0/24 (не 10.0.2.2/10.0.2.3), опционально с /24");
      } else if (rawStaticIp) {
        const last = Number(rawStaticIp.split("/")[0].split(".")[3]);
        if (!Number.isInteger(last) || last < 1 || last > 254 || last === 2 || last === 3) {
          err("staticIp", "microVM: 10.0.2.2 (шлюз) и 10.0.2.3 (DNS) зарезервированы — выберите другой адрес из 10.0.2.0/24");
        }
      }
      const badPort = firstPortBelow1024(s.ports);
      if (badPort !== undefined) {
        warn("ports", `microVM: host-порт ${badPort} < 1024 идёт через relay sandbox-privhelper (setuid root; loopback-only для non-root)`);
      }
      if (s.staticMac.trim() && !MAC_RE.test(s.staticMac.trim())) {
        err("staticMac", "Static MAC: формат xx:xx:xx:xx:xx:xx");
      }
      if (spoofOn && s.staticMac.trim()) {
        warn("sp_network_enabled", "Static MAC перекрывает spoofing.network MAC");
      }
      if (managed) {
        warn("rules", "microVM managed: nftables и DNS-фильтр применяются внутри гостя");
      }
    }
    if (s.filesystemMode !== "overlay") {
      lock("vmDisk", "только для filesystem=overlay (ephemeral/readonly не используют root.img)");
    }
    if (
      Number.isFinite(vmMemoryMb) && vmMemoryMb > 0 &&
      Number.isFinite(limitsMemoryMb) && limitsMemoryMb > 0 &&
      limitsMemoryMb < vmMemoryMb + 64
    ) {
      warn("memory", `memory.max < RAM гостя (${vmMemoryMb} MB) + overhead QEMU — VM может быть убита OOM`);
    }
    warn("spoofProfile", "microVM: мониторы/Wayland недоступны; CPUID/hideHypervisor/TSC — QEMU CPU + shim, browser — host-хелпер");
  } else {
    if (s.existingEncryptionEnabled) {
      lock("rootProtection", "нельзя изменить после инициализации контейнера");
    }
    if (!s.encryptionEnabled) {
      force("rootProtection", false, "требуется Encrypt");
      lock("autoLock", "требуется Encrypt");
      lock("encryptSnapshots", "требуется Encrypt");
    }
    if (s.packageInstall) {
      force("privUid", "0", "package install: root uid 0 внутри userns (sudo)");
      force("privGid", "0", "package install: root gid 0 внутри userns (sudo)");
      force("filesystem", "overlay", "package install: нужен overlay для /usr /etc /var");
      lock("filesystem", "package install: нужен overlay для /usr /etc /var");
    }
  }

  // Desktop dependencies
  if (!microvm) {
    if (!s.wayland) {
      force("nestedWayland", false, "требуется Wayland");
      lock("clipboard", "требуется Wayland");
    }
    if (!s.audio) lock("pulseOnly", "требуется Audio");
    if (!s.dbus) {
      lock("dbusFilter", "требуется D-Bus");
      lock("dbusAllow", "требуется D-Bus");
      lock("dbusDeny", "требуется D-Bus");
    }
    if (s.protect) {
      if (s.x11) warn("x11", "protect обычно отключает X11");
      if (s.clipboard === "host") warn("clipboard", "protect обычно включает private/none clipboard");
      if (!s.pulseOnly) warn("pulseOnly", "protect обычно включает pulse-only");
      if (!s.dbusFilter) warn("dbusFilter", "protect обычно включает D-Bus filter");
      if (!s.nestedWayland) warn("nestedWayland", "protect обычно включает nested Wayland");
    }
  }

  // Network compatibility
  if (!microvm) {
    if (isolatedNet) {
      for (const id of ["netBackend", "proxy", "proxyMode", "dnsEnabled", "dnsMode", "dnsAllow", "dnsDeny", "dnsServers", "rules", "ports", "staticIp", "staticMac", "incoming"]) {
        lock(id, "требуется Network = managed");
      }
      force("proxyMode", "off", "сеть isolated: proxy не используется");
    } else if (hostNet) {
      for (const id of ["netBackend", "dnsEnabled", "dnsMode", "dnsAllow", "dnsDeny", "dnsServers", "rules", "ports", "staticIp", "staticMac", "incoming"]) {
        lock(id, "только в Network = managed");
      }
      if (!proxy) {
        force("proxyMode", "off", "сначала укажите Proxy URL");
        lock("proxyMode", "сначала укажите Proxy URL");
      } else {
        restrict("proxyMode", ["off", "env"], "host: только env/off proxy");
        if (s.proxyMode === "transparent" || s.proxyMode === "both") {
          force("proxyMode", "env", "host: transparent proxy требует managed netns");
        }
      }
    } else if (managed) {
      if (!proxy) {
        force("proxyMode", "off", "сначала укажите Proxy URL");
        lock("proxyMode", "сначала укажите Proxy URL");
      } else {
        restrict("proxyMode", ["off", "env", "transparent", "both"]);
      }
      if (s.netBackend === "slirp4netns") {
        force("staticIp", "", "slirp4netns не поддерживает static IP");
        lock("staticIp", "slirp4netns не поддерживает static IP");
      }
    }
  }

  // Security dependencies
  if (!s.seccomp) lock("seccompMode", "требуется Seccomp");
  if (!s.landlock) {
    for (const id of ["landlockMode", "landlockAllow", "landlockDeny", "landlockAccess", "landlockNet", "landlockConnectPorts", "landlockBindPorts"]) {
      lock(id, "требуется Landlock");
    }
  } else if (s.landlockMode === "allowlist" && s.landlockAllow.trim() === "") {
    err("landlockAllow", "Landlock allowlist требует хотя бы один путь");
  }

  // Privacy / fingerprinting dependencies
  if (!s.antiFingerprint) {
    for (const id of ["fpMachineId", "fpPasswd", "fpMac", "fpIp"]) lock(id, "требуется Anti-fingerprint");
  }

  // Spoofing compatibility
  if (!spoofOn) {
    for (const g of SPOOF_GROUP_KEYS) {
      lock(`sp_${g}_enabled`, "сначала включите Spoofing");
      for (const f of SPOOF_GROUP_FIELDS[g]) lock(f, "сначала включите Spoofing");
    }
  } else {
    for (const g of SPOOF_GROUP_KEYS) {
      const gid = `sp_${g}_enabled`;
      const groupOn = spoofGroupOn(g);
      if (g === "tcp" && !managed && !microvm) {
        force(gid, false, "TCP-профиль требует Network = managed");
        for (const f of SPOOF_GROUP_FIELDS[g]) lock(f, "TCP-профиль требует Network = managed");
        continue;
      }
      if (!groupOn) {
        for (const f of SPOOF_GROUP_FIELDS[g]) lock(f, `группа ${g} выключена`);
        continue;
      }
      if (microvm && g === "monitors") {
        warn(gid, "microVM headless: мониторы не применяются");
      }
      if (g === "antiVm" && !microvm) {
        warn("sp_antiVm_smbios", "SMBIOS anti-VM применяется только в microVM");
        if (!spoofGroupOn("cpu")) warn("sp_antiVm_hideHypervisor", "не применяется: группа CPU выключена");
      }
      if (g === "antiVm" && microvm) {
        if (spoofField("sp_antiVm_smbios") && !spoofGroupOn("dmi")) {
          warn("sp_antiVm_smbios", "включите группу DMI, чтобы подменить SMBIOS/DMI-таблицы");
        }
      }
      if (g === "browser") {
        const osPreset = String(spoofField("sp_os_preset") || "auto");
        const platform = resolveSpoofingBrowserPlatform({
          preset: osPreset === "auto" ? undefined : (osPreset as SpoofingOsPresetId),
        });
        const allowedProfiles = ["auto", ...SPOOFING_BROWSER_PROFILES.filter((p) => p.platforms.includes(platform)).map((p) => p.id)];
        restrict("sp_browser_profile", allowedProfiles, `совместимость с OS (${platform})`);
        const chosen = String(spoofField("sp_browser_profile") || "auto");
        if (chosen !== "auto" && !allowedProfiles.includes(chosen)) {
          const prof = resolveSpoofingBrowserProfile(chosen);
          err("sp_browser_profile", `профиль ${prof?.label ?? chosen} несовместим с OS-платформой ${platform}; выберите ${allowedProfiles.slice(1).join("/")}`);
        }
        if (hostNet || (microvm && !isolatedNet)) {
          warn(gid, microvm
            ? "microVM: перехват через host-хелпер + guest relay (env proxy, Chromium flags, прозрачный redirect 443)"
            : "host-сеть: перехват только proxy-aware приложений (env proxy); managed — прозрачный 80/443");
        } else if (isolatedNet) {
          warn(gid, "сеть isolated: TLS/UA-перехват не применяется (нет egress)");
        }
      }
      if (g === "network" && !microvm && !managed) {
        warn(gid, "spoofing.network применяется только при Network = managed");
        for (const f of SPOOF_GROUP_FIELDS[g]) lock(f, "spoofing.network требует Network = managed");
      }
      if (g === "monitors" && !microvm) {
        force("wayland", true, "требуется spoofing.monitors");
        force("nestedWayland", true, "требуется spoofing.monitors");
        force("x11", false, "spoofing.monitors отключает X11");
        lock("wayland", "требуется spoofing.monitors (выключите мониторы, чтобы изменить)");
        lock("nestedWayland", "требуется spoofing.monitors");
        lock("x11", "spoofing.monitors отключает X11");
      }
      if (g === "gpu" && !microvm) {
        force("gpu", false, "spoofing.gpu: реальный /dev/dri не пробрасывается");
        lock("gpu", "spoofing.gpu: реальный /dev/dri не пробрасывается");
      }
      if ((g === "disks" || g === "sensors") && s.dbus && !s.dbusFilter && !microvm) {
        warn("dbusFilter", "без D-Bus filter UPower/UDisks2 раскроют реальные данные");
      }
    }
  }

  return out;
}
