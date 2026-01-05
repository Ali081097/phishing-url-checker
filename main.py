from checker import analyze_url
def print_result(result: dict) -> None:
    if not result.get("ok"):
        print(f"[!] Error: {result.get('error')}")
        return

    print("\n=== Phishing URL Checker ===")
    print(f"Input      : {result['input']}")
    print(f"Normalized : {result['normalized']}")
    print(f"Domain     : {result['domain']}")
    print(f"Risk       : {result['risk']}")
    print(f"Score      : {result['score']}/100")

    if result["signals"]:
        print("\nSignals:")
        for s in result["signals"]:
            print(f" - {s}")
    else:
        print("\nSignals: None")

def main():
    while True:
        raw = input("\nEnter a URL (or 'q' to quit): ").strip()
        if raw.lower() in {"q", "quit", "exit"}:
            break
        result = analyze_url(raw)
        print_result(result)

if __name__ == "__main__":
    main()