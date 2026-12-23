"""Frozen results of difference analysis on the test corpus."""

GOLDEN_OUTCOMES = {
    'certified-with-indirect-refs-in-dir.pdf': {0: 'SuspiciousModification'},
    'coverage-anomalies/base.pdf': {0: 'LTA_UPDATES'},
    'coverage-anomalies/one-byterange.pdf': {0: 'LTA_UPDATES'},
    'coverage-anomalies/signature-gap-too-big.pdf': {0: 'LTA_UPDATES'},
    'coverage-anomalies/tail-uncovered.pdf': {0: 'LTA_UPDATES'},
    'coverage-anomalies/weird-byterange.pdf': {0: 'LTA_UPDATES'},
    'ed448-disallowed-hash.pdf': {0: 'PdfReadError'},
    'ed448-shake256-nolen.pdf': {0: 'PdfReadError'},
    'extensions-direct.pdf': {
        0: 'PdfReadError',
        1: 'FORM_FILLING',
        2: 'FORM_FILLING',
    },
    'extensions-indirect-not-all-paths.pdf': {
        0: 'PdfReadError',
        1: 'SuspiciousModification',
        2: 'SuspiciousModification',
    },
    'extensions-indirect.pdf': {
        0: 'PdfReadError',
        1: 'FORM_FILLING',
        2: 'FORM_FILLING',
    },
    'extensions-update-direct.pdf': {
        0: 'PdfReadError',
        1: 'FORM_FILLING',
        2: 'FORM_FILLING',
    },
    'extensions-update-indirect.pdf': {
        0: 'PdfReadError',
        1: 'FORM_FILLING',
        2: 'FORM_FILLING',
    },
    'fontembed.pdf': {0: 'PdfReadError'},
    'form-tree-circular-ref-input.pdf': {
        0: 'PdfReadError',
        1: 'RecursionError',
    },
    'form-update-ap-indirect-sneaky-trailer.pdf': {0: 'SuspiciousModification'},
    'form-update-no-override-appearance-stream-ap-indirect-sneaky.pdf': {
        0: 'SuspiciousModification'
    },
    'form-update-no-override-appearance-stream-ap-indirect.pdf': {
        0: 'FORM_FILLING'
    },
    'form-update-original-ap-type-wrong.pdf': {0: 'FORM_FILLING'},
    'form-update-override-appearance-stream-ap-indirect-sneaky.pdf': {
        0: 'SuspiciousModification'
    },
    'form-update-override-appearance-stream-ap-indirect.pdf': {
        0: 'FORM_FILLING'
    },
    'form-update-override-appearance-stream-sneaky.pdf': {
        0: 'SuspiciousModification'
    },
    'form-update-override-appearance-stream.pdf': {0: 'FORM_FILLING'},
    'layout-tests/arabic-box.pdf': {0: 'PdfReadError'},
    'layout-tests/code128-test.pdf': {0: 'PdfReadError'},
    'layout-tests/form-fill-result.pdf': {
        0: 'PdfReadError',
        1: 'SuspiciousModification',
        2: 'FORM_FILLING',
    },
    'layout-tests/leaky-graphics-state-stamp-no-corr-result.pdf': {
        0: 'PdfReadError'
    },
    'layout-tests/leaky-graphics-state-stamp-result.pdf': {0: 'PdfReadError'},
    'minimal-annotless.pdf': {0: 'PdfReadError'},
    'minimal-broken-xref-size.pdf': {0: 'PdfReadError'},
    'minimal-hybrid-xref-mswordstyle.pdf': {0: 'PdfReadError'},
    'minimal-hybrid-xref-weirdgen.pdf': {0: 'SuspiciousModification'},
    'minimal-hybrid-xref.pdf': {0: 'SuspiciousModification'},
    'minimal-one-field-indir-annots.pdf': {0: 'PdfReadError'},
    'minimal-signed-twice-both-created.pdf': {
        0: 'SuspiciousModification',
        1: 'FORM_FILLING',
    },
    'minimal-signed-twice-no-sig-type.pdf': {
        0: 'PdfReadError',
        1: 'FORM_FILLING',
    },
    'minimal-signed-twice-second-created.pdf': {
        0: 'SuspiciousModification',
        1: 'FORM_FILLING',
    },
    'minimal-two-fields-signed-twice.pdf': {
        0: 'SuspiciousModification',
        1: 'FORM_FILLING',
    },
    'minimal-two-fields.pdf': {0: 'PdfReadError'},
    'minimal-with-field.pdf': {0: 'PdfReadError'},
    'minimal-with-simple-form.pdf': {
        0: 'PdfReadError',
        1: 'SuspiciousModification',
    },
    'minimal-with-textfield-group-var.pdf': {
        0: 'PdfReadError',
        1: 'SuspiciousModification',
    },
    'minimal-with-textfield-group.pdf': {
        0: 'PdfReadError',
        1: 'SuspiciousModification',
    },
    'pades-lta-dss-indirect-arrs-test-2.pdf': {
        0: 'PdfReadError',
        1: 'FORM_FILLING',
        2: 'FORM_FILLING',
        3: 'FORM_FILLING',
        4: 'FORM_FILLING',
        5: 'LTA_UPDATES',
    },
    'pades-lta-dss-indirect-arrs-test.pdf': {
        0: 'PdfReadError',
        1: 'FORM_FILLING',
        2: 'LTA_UPDATES',
        3: 'LTA_UPDATES',
    },
    'pades-with-old-style-signing-cert-attr-issser.pdf': {0: 'PdfReadError'},
    'pades-with-old-style-signing-cert-attr.pdf': {0: 'PdfReadError'},
    'pdf-sig-with-econtent.pdf': {0: 'PdfReadError'},
    'separate-annots-kids-indir.pdf': {0: 'PdfReadError', 1: 'FORM_FILLING'},
    'sig-no-signed-attrs.pdf': {0: 'PdfReadError'},
    'sig-with-ski-sid.pdf': {0: 'PdfReadError', 1: 'FORM_FILLING'},
    'signed-encrypted-pubkey-with-catalog-ref.pdf': {
        0: 'SuspiciousModification'
    },
    'generated:chain-acroform-10': {
        0: 'SuspiciousModification',
        1: 'SuspiciousModification',
    },
    'generated:chain-acroform-3': {
        0: 'SuspiciousModification',
        1: 'SuspiciousModification',
    },
    'generated:chain-dead-10': {0: 'SuspiciousModification', 1: 'FORM_FILLING'},
    'generated:chain-dead-3': {0: 'SuspiciousModification', 1: 'FORM_FILLING'},
    'generated:chain-override-10': {
        0: 'SuspiciousModification',
        1: 'LTA_UPDATES',
    },
    'generated:chain-override-3': {
        0: 'SuspiciousModification',
        1: 'LTA_UPDATES',
    },
    'generated:shared-nested-resources-signed-twice': {
        0: 'SuspiciousModification',
        1: 'FORM_FILLING',
    },
    'generated:shared-object-overridden': {
        0: 'SuspiciousModification',
        1: 'SuspiciousModification',
    },
}
