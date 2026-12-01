# Cafe_Firmware

Official firmware preservation archive and toolkit for the Nintendo Wii U (`Cafe OS` and `vWii`).

## Archives

- `Firmware.<VERSION>.zip`: Verified encrypted NUS / WUP packages (`title.tmd`, `title.tik`, `title.cert`, `.app`, `.h3`).
- `Extracted.Firmware.<VERSION>.zip`: Verified decrypted system files in native Cemu / NAND layout (`slc01`, `mlc01`, `slccmpt01`).

## Keys

No encryption keys or console dumps are included in this repository. Set them as GitHub Actions secrets or local environment variables:

- `WIIU_COMMON_KEY`: 32-character hex Wii U Common Key (or pass `--otp <path>`).
- `VWII_COMMON_KEY`: 32-character hex vWii Common Key (required for vWii titles).
- `WII_COMMON_KEY`: 32-character hex Wii Common Key (optional).
- `WII_KOREAN_KEY`: 32-character hex Wii Korean Key (optional).

## Usage

```bash
pip install -r requirements.txt

python3 firmware_downloader.py --latest --extract-data
python3 firmware_downloader.py 5.5.5 --extract-data
python3 firmware_downloader.py --allversion --extract-data --datfile
python3 firmware_downloader.py --dat-from-zips

python3 verify_firmware_manifest.py check --manifest manifests/1.0.2U.manifest --nus
python3 wiiu_nand.py verify --dump-dir /path/to/nand_dump
```

# Thx.

- Thx @leo__oliveira on twitter for 1.0.2U dump!
- Thx ninupdates by yellows8 for 2.x.x+! :)
- And a big thanks to the wii u community in general for all the tools / resources!!
