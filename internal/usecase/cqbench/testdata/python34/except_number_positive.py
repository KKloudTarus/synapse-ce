def parse(text: str):
    try:
        return int(text)
    except Exception:
        return None
