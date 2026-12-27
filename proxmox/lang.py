"""Two languages, side by side in the code. The page sends ?lang=fr or ?lang=en with each call."""
import threading

_now = threading.local()


def use(lang):
    """Language of the current request (one thread per request)."""
    _now.lang = "fr" if lang == "fr" else "en"


def tr(en, fr):
    return fr if getattr(_now, "lang", "en") == "fr" else en


class Both:
    """Text defined when the module loads, or kept in the cache: the language is chosen when it is shown."""

    def __init__(self, en, fr):
        self.en, self.fr = en, fr

    def __str__(self):
        return tr(self.en, self.fr)

    def data(self):
        return {"en": self.en, "fr": self.fr}
