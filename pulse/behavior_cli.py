"""Local JSONL training and scoring; no network or automatic data collection."""
import argparse
import json
from pathlib import Path
from pulse.behavior import Model, evaluate, split, train


def load_model(path):
    return Model.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    fit = commands.add_parser("train")
    fit.add_argument("dataset")
    fit.add_argument("--holdout", nargs="+", required=True)
    fit.add_argument("--model", required=True)
    score = commands.add_parser("score")
    score.add_argument("model")
    score.add_argument("window")
    args = parser.parse_args()
    try:
        if args.command == "train":
            rows = [json.loads(line) for line in
                    Path(args.dataset).read_text(encoding="utf-8").splitlines()
                    if line.strip()]
            training, testing = split(rows, args.holdout)
            model = train(training)
            report = evaluate(model, testing)
            with Path(args.model).open("x", encoding="utf-8") as f:
                json.dump(model.to_dict(), f, indent=2, allow_nan=False)
            print(json.dumps(report, indent=2, allow_nan=False))
        else:
            window = json.loads(Path(args.window).read_text(encoding="utf-8"))
            print(json.dumps(load_model(args.model).predict(window), indent=2))
    except (ValueError, KeyError, TypeError, OSError, OverflowError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
