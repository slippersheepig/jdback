#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Qinglong notify.py compatibility shim for jdback script_runner.
Captures notify.send(title, content) invocations into YYB_NOTIFY_CAPTURE_FILE
instead of sending global Qinglong notifications.
"""

from __future__ import annotations

import json
import os
import time


def send(title: str, content: str) -> None:
    capture_path = os.environ.get("YYB_NOTIFY_CAPTURE_FILE", "").strip()
    record = {
        "title": str(title or "").strip(),
        "content": str(content or "").strip(),
        "ts": int(time.time()),
    }
    if capture_path:
        try:
            with open(capture_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            return
        except Exception:
            pass
    if record["title"] or record["content"]:
        print(f"[notify-capture] {record['title']}: {record['content']}")
