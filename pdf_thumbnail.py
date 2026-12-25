"""Render a book's first page: python pdf_thumbnail.py <pdf> <image> <max CPU seconds>

app.py runs this as a separate process, because rendering holds up every other
thread of the process it runs in, and a hostile or broken PDF can make it take
very long, use a lot of memory or crash.
"""
import resource
import sys

import pymupdf

SCALE = 0.25
MAX_PIXELS = 1000  # longest side; pages can claim to be kilometres wide
MAX_MEMORY = 2 * 1024 ** 3
NEEDS_PASSWORD = 3  # exit code


def limit(kind, value):
    _, hard = resource.getrlimit(kind)
    if hard == resource.RLIM_INFINITY or value < hard:
        try:
            resource.setrlimit(kind, (value, hard))
        except (OSError, ValueError):
            pass  # macOS doesn't support limiting memory


def main():
    source, target, max_seconds = sys.argv[1], sys.argv[2], int(sys.argv[3])
    limit(resource.RLIMIT_CPU, max_seconds)
    limit(resource.RLIMIT_AS, MAX_MEMORY)
    with pymupdf.open(source) as doc:
        if doc.needs_pass:
            sys.exit(NEEDS_PASSWORD)
        page = doc[0]
        longest = max(page.rect.width, page.rect.height, 1)
        scale = min(SCALE, MAX_PIXELS / longest)
        pix = page.get_pixmap(matrix=pymupdf.Matrix(scale, scale))
        pix.save(target, jpg_quality=70)


if __name__ == "__main__":
    main()
