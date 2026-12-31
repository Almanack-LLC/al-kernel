<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Almanack LLC -->
# The license of the 26 Unihan tables

FreeBSD's iconv has 26 tables for HKSCS, CNS 11643 and ISO-IR-165
(`share/i18n/csmapper/{BIG5,CNS,GB}`) that were made from Unicode's Unihan
database. Their headers name the database, its version (5.0.0, or 5.1.0 for
HKSCS) and, for the terms, `http://www.unicode.org/terms_of_use.html`. They
have no license text. `notices.tsv` has them as Unicode-3.0, because of what
Unicode publishes (read on 2026-12-31; no copies are kept here):

- `https://www.unicode.org/Public/5.0.0/ucd/` and
  `https://www.unicode.org/Public/5.1.0/ucd/`, the directories of these two
  versions, have `Unihan.zip` and say at their foot: "All the contents of this
  directory are governed by the Terms of Use", with a link to the next page.
- `https://www.unicode.org/copyright.html`, those terms: data files are the
  files under `/Public/` and some other directories; section 3.3 puts them
  under the Unicode License v3 unless a file says otherwise. The headers here
  say nothing else, they point to the terms.
- `https://www.unicode.org/license.txt`, that license: use, copy, modify,
  merge, publish, distribute and sell, if the notice goes along. The same
  license with CLDR 48.2 is in `../root/locale/cldr-48.2-LICENSE`.

Debian does the same: its `unicode-data` has `UCD.zip` and `Unihan.zip` under
one copy of Unicode's license for data files, with nothing apart for Unihan.

The tables of 1990s mapping files (`LicenseRef-Unicode-mapping`) are another
matter: those files have terms of their own.
