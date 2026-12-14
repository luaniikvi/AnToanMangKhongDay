"""Windows GUI entry point. Keep resource paths identical to the desktop launcher."""
import multiprocessing

if __name__ == "__main__":
    multiprocessing.freeze_support()
    from scripts.desktop import main
    main()
