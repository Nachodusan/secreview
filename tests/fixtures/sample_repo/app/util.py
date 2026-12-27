import os
import re


def normalize_name(value):
    return value.strip().lower()


def safe_filename(name):
    base = os.path.basename(name)
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", base):
        raise ValueError("invalid file name")
    return os.path.join("/srv/files", base)


def make_counter():
    count = 0

    def increment(step):
        nonlocal count
        count += step
        return count

    return increment
