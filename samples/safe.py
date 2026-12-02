"""안전하다고 판단되는 정규식 모음 (RedosCheck 샘플)."""
import re

USERNAME = re.compile(r"^[a-z0-9_]{3,16}$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
CSV_INTS = re.compile(r"(\d+,)+\d+")          # 쉼표 구분자가 있어 모호하지 않음
EMAIL = re.compile(r"^[\w.+-]+@[\w-]+\.[\w.]+$")
HEX = re.compile(r"^(?:[0-9a-f]{2})+$")
