default:
    @just --list

fetch:
    uv run ./scripts/fetch_sheets.py

merge:
    uv run ./scripts/merge_data.py

parser := env("FFRK_PARSER", "../ffrk-ability-parser")

# Generate card effects (who each effect lands on) with the parser's batch, from
# data/raw/toolkit into data/raw/cards.json for `just merge`. The file records the
# parser's commit (parser.commit, and parser.dirty for uncommitted changes).
cards:
    node {{parser}}/scripts/batch_parse.mjs data/raw/toolkit --cards --out data/raw

# Read-only analysis helpers (safe to allowlist). See scripts/analyze.py.

# Parse every soul break and report per-tier counts + empty descriptions.
check-merge:
    uv run ./scripts/analyze.py merge-check

# Survey a tier's raw sheet structure (group sizes, effect formats).
check-tier TIER:
    uv run ./scripts/analyze.py tier {{TIER}}

# Show parsed description sections for a soul break id or a tier sample.
check-sections KEY:
    uv run ./scripts/analyze.py sections {{KEY}}

render ID:
    uv run ./scripts/render_card.py --id {{ID}} --show

run:
    ./scripts/dev.sh

# Lint and check formatting of the JS (card/, static/, worker/; config in biome.json).
# Biome runs through npx at a pinned version: no package.json or node_modules.
biome := "npx --yes @biomejs/biome@2.6.12"

lint:
    {{biome}} check

# Format the JS and apply Biome's safe lint fixes.
fmt:
    {{biome}} check --write

# Card preview with live reload on :8001 (never cached; reloads open pages when
# anything in card/ changes). E.g. /card/compare.html?w=400&ids=20460018,22300022
preview:
    python3 ./scripts/dev_preview.py

# Render every soul break's OG card into data/og/. Skips cards already rendered;
# after a design change, `just render-all --force`.
render-all *ARGS:
    uv run ./scripts/render_card.py --all {{ARGS}}

deploy-worker:
    (cd worker && npx wrangler login && npx wrangler deploy --env="")

upload-cards:
    ./scripts/upload_og.sh

# Download raw toolkit JSON for soul breaks not yet ✓ in the sheet (throttled).
fetch-toolkit *ARGS:
    uv run ./scripts/fetch_toolkit_json.py {{ARGS}}

# Download every soul break's toolkit JSON into data/raw/toolkit (throttled).
sync-toolkit:
    uv run ./scripts/fetch_toolkit_json.py --which all --delay 0.2 --max-pages 20

# One time: create the Android emulator used to capture game traffic.
emulator-setup:
    ./proxy/emulator/setup.sh

# Boot the capture emulator with the proxy's certificate and proxy settings.
emulator:
    ./proxy/emulator/start.sh

# Install the game on the capture emulator (an .apk, its split .apks, or an .xapk).
emulator-install +FILES:
    ./proxy/emulator/install.sh {{FILES}}

emulator-stop:
    ./proxy/emulator/stop.sh

# Record the game's inventory lists and battle data while you play.
proxy:
    mitmdump -q --allow-hosts 'mbga\.jp' -s proxy/ffrk_multi_processor.py

# Rebuild data/raw/captured* from every saved battle, e.g. after changing the extractor.
reprocess-battles:
    python3 proxy/battle_capture.py ffrk_data/battles/*.json

# List the soul breaks and legend materia still worth capturing, in suggested parties.
capture-list:
    uv run ./scripts/capture_list.py

# Add captured soul breaks to data/raw/toolkit for `just cards`; toolkit files win.
import-captured:
    cp -vn data/raw/captured/*.json data/raw/toolkit/ || true
