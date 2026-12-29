def parse(text: str):
    try:
        return text[0]
    except IndexError:
        return None
