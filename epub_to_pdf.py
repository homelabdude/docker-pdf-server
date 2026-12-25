"""Convert an EPUB to PDF: python epub_to_pdf.py <epub> <pdf> <max CPU seconds>

app.py runs this as a separate process, because a conversion can hold up every
other thread of the process it runs in and can't be interrupted from there.
"""
import resource
import sys

import pymupdf


def main():
    source, target, max_seconds = sys.argv[1], sys.argv[2], int(sys.argv[3])
    # app.py stops slow conversions; this still applies if app.py itself dies.
    _, hard = resource.getrlimit(resource.RLIMIT_CPU)
    if hard == resource.RLIM_INFINITY or max_seconds < hard:
        resource.setrlimit(resource.RLIMIT_CPU, (max_seconds, hard))
    with pymupdf.open(source) as doc:
        pdf_bytes = doc.convert_to_pdf()
    with open(target, "wb") as f:
        f.write(pdf_bytes)


if __name__ == "__main__":
    main()
