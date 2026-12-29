def parse(text: str):
    try:
        return int(text)
    except ValueError:
        return None
