"""Checksum-aware Luhn & Verhoeff D5 PII redaction verification tests."""

from __future__ import annotations

from security_boundary.pii_redactor import (
    LUHN_PLACEHOLDER,
    VERHOEFF_PLACEHOLDER,
    generate_luhn_number,
    generate_non_luhn_number,
    generate_verhoeff_id,
    is_valid_luhn,
    is_valid_verhoeff,
    redact_payload,
    redact_text,
)


def test_luhn_redacts_valid_cards_and_preserves_non_luhn_erp_document_ids() -> None:
    valid_card = generate_luhn_number("453201511283036")
    formatted_card = f"{valid_card[:4]}-{valid_card[4:8]}-{valid_card[8:12]}-{valid_card[12:]}"
    erp_doc_id = generate_non_luhn_number("492018475612938")

    assert is_valid_luhn(valid_card)
    assert not is_valid_luhn(erp_doc_id)

    text = (
        f"GRN mismatch on ERP document {erp_doc_id}; "
        f"driver card {valid_card} and backup {formatted_card} captured."
    )
    sanitized, total, luhn_cnt, verhoeff_cnt = redact_text(text)
    assert luhn_cnt == 2
    assert verhoeff_cnt == 0
    assert total == 2
    assert valid_card not in sanitized
    assert formatted_card not in sanitized
    assert erp_doc_id in sanitized
    assert sanitized.count(LUHN_PLACEHOLDER) == 2


def test_zero_false_positive_on_100_non_luhn_16_digit_erp_ids() -> None:
    erp_ids = [generate_non_luhn_number(f"88102{i:010d}") for i in range(100)]
    for erp_id in erp_ids:
        sanitized, count, _, _ = redact_text(f"Document reference {erp_id} posted.")
        assert count == 0
        assert erp_id in sanitized


def test_verhoeff_d5_redacts_valid_12_digit_ids_and_preserves_invalid_12_digit_numbers() -> None:
    valid_aadhaar = generate_verhoeff_id("49911866524")
    spaced_aadhaar = f"{valid_aadhaar[:4]} {valid_aadhaar[4:8]} {valid_aadhaar[8:]}"
    # Flip last digit to break Verhoeff D5 checksum
    invalid_12_digit = f"{valid_aadhaar[:-1]}{(int(valid_aadhaar[-1]) + 1) % 10}"

    assert is_valid_verhoeff(valid_aadhaar)
    assert not is_valid_verhoeff(invalid_12_digit)

    text = f"KYC {valid_aadhaar} and {spaced_aadhaar}; batch token {invalid_12_digit}."
    sanitized, total, luhn_cnt, verhoeff_cnt = redact_text(text)
    assert verhoeff_cnt == 2
    assert luhn_cnt == 0
    assert total == 2
    assert valid_aadhaar not in sanitized
    assert spaced_aadhaar not in sanitized
    assert invalid_12_digit in sanitized
    assert sanitized.count(VERHOEFF_PLACEHOLDER) == 2


def test_recursive_json_payload_redaction() -> None:
    card = generate_luhn_number("542523343010990")
    aadhaar = generate_verhoeff_id("78412904311")
    erp_id = generate_non_luhn_number("492018475612938")

    payload = {
        "erp_document_id": erp_id,
        "notes": [f"Vendor KYC {aadhaar}", {"card_ref": card}],
    }
    res = redact_payload(payload)
    assert res.redactions_count == 2
    assert res.luhn_redactions == 1
    assert res.verhoeff_redactions == 1
    assert res.payload["erp_document_id"] == erp_id
    assert res.payload["notes"][0] == f"Vendor KYC {VERHOEFF_PLACEHOLDER}"
    assert res.payload["notes"][1]["card_ref"] == LUHN_PLACEHOLDER
