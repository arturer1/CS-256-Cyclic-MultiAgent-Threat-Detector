"""Export readable transcripts from existing evaluation JSON without model calls."""
import argparse
import json
from pathlib import Path
from dotenv import load_dotenv
from tools.reporting import ScenarioRecorder


def export_outputs(run_directory):
    count = 0
    for path in sorted(Path(run_directory).rglob("[0-9][0-9][0-9][0-9].json")):
        row = json.loads(path.read_text(encoding="utf-8"))
        if "scenario_id" not in row or "calls" not in row:
            continue
        # Do not overwrite the original JSON or invent missing old diagnostics.
        ScenarioRecorder(path.parent, int(path.stem), row, checkpoint=False).write_text()
        count += 1
    return count


if __name__ == "__main__":
    load_dotenv()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_directory")
    args = parser.parse_args()
    print(f"Exported {export_outputs(args.run_directory)} scenario transcripts.")
