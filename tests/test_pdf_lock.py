"""Password-locked PDF reports (engage slice 5): encrypt with pypdf, random password."""

from __future__ import annotations

import io

import pytest

from droidreaver.assessment.pdf import PdfError, encrypt_pdf, generate_password

pypdf = pytest.importorskip("pypdf")


def _tiny_pdf() -> bytes:
    """A minimal but valid single-page PDF, built at runtime (no fixture file)."""
    from pypdf import PdfWriter

    w = PdfWriter()
    w.add_blank_page(width=200, height=200)
    buf = io.BytesIO()
    w.write(buf)
    return buf.getvalue()


def test_generate_password_is_nonempty_and_varies() -> None:
    a, b = generate_password(), generate_password()
    assert a and b and a != b


def test_encrypt_locks_the_pdf_and_the_password_opens_it() -> None:
    from pypdf import PdfReader

    pdf = _tiny_pdf()
    assert not PdfReader(io.BytesIO(pdf)).is_encrypted
    pw = generate_password()
    locked = encrypt_pdf(pdf, pw)
    r = PdfReader(io.BytesIO(locked))
    assert r.is_encrypted
    assert r.decrypt(pw)  # the right password opens it
    assert len(r.pages) == 1


def test_encrypt_refuses_non_pdf_input() -> None:
    with pytest.raises(PdfError):
        encrypt_pdf(b"not a pdf", "pw")
