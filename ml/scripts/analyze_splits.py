
import pandas as pd
from pathlib import Path

DATA_DIR = Path("C:/Users/sheik/Downloads/GuardURL/ml/data/processed")

def analyze_splits():
    train_df = pd.read_parquet(DATA_DIR / "train.parquet")
    val_df = pd.read_parquet(DATA_DIR / "val.parquet")
    test_df = pd.read_parquet(DATA_DIR / "test.parquet")

    for name, df in [("train", train_df), ("val", val_df), ("test", test_df)]:
        print(f"\n--- {name} set ---")
        print(f"Total rows: {len(df)}")
        print(f"Label distribution:\n{df['label'].value_counts(normalize=True)}")
        print(f"Source distribution:\n{df['source'].value_counts()}")
        print(f"Benign source distribution:\n{df[df['label'] == 0]['source'].value_counts(normalize=True)}")

if __name__ == "__main__":
    analyze_splits()
