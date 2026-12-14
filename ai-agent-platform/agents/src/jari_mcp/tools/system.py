"""Laptop / system monitoring. Read-only by design: no kill, no shell exec."""
import json
import shutil
import subprocess

import psutil


def _nvidia_smi() -> list[dict]:
    exe = shutil.which("nvidia-smi")
    if not exe:
        return [{"error": "nvidia-smi not found - is the NVIDIA driver installed / dGPU enabled?"}]
    fields = "name,driver_version,memory.total,memory.used,utilization.gpu,temperature.gpu,power.draw"
    out = subprocess.run(
        [exe, f"--query-gpu={fields}", "--format=csv,noheader,nounits"],
        capture_output=True, text=True, timeout=10,
    )
    gpus = []
    for line in out.stdout.strip().splitlines():
        v = [x.strip() for x in line.split(",")]
        gpus.append(dict(zip(["name", "driver", "vram_total_mb", "vram_used_mb", "util_pct", "temp_c", "power_w"], v)))
    return gpus


def register(mcp):
    @mcp.tool()
    def gpu_status() -> str:
        """NVIDIA GPU name, VRAM use, utilisation, temperature and power draw."""
        return json.dumps(_nvidia_smi(), indent=2)

    @mcp.tool()
    def system_status() -> str:
        """CPU, RAM, disk, battery and top 5 processes by memory."""
        bat = psutil.sensors_battery()
        procs = sorted(
            (p.info for p in psutil.process_iter(["name", "memory_info"]) if p.info["memory_info"]),
            key=lambda i: i["memory_info"].rss, reverse=True,
        )[:5]
        return json.dumps({
            "cpu_pct": psutil.cpu_percent(interval=0.5),
            "cpu_cores": psutil.cpu_count(),
            "ram_used_gb": round(psutil.virtual_memory().used / 1e9, 1),
            "ram_total_gb": round(psutil.virtual_memory().total / 1e9, 1),
            "disk_free_gb": round(psutil.disk_usage("/").free / 1e9, 1),
            "battery_pct": bat.percent if bat else None,
            "on_ac": bat.power_plugged if bat else None,
            "top_processes": [{"name": p["name"], "rss_mb": p["memory_info"].rss // 2**20} for p in procs],
        }, indent=2)
