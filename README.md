# Demosaic Tool for Unity Games

<p align="center"><img src="demosaic colMask.png" width="112" alt="Demosaic Tool icon"></p>

A GUI tool for modifying shaders in Unity game assets to remove mosaic/censor effects. It is built using Python and UnityPy.

This tool can operate in two modes:
1.  **Normal Mode**: Directly modifies asset files (e.g., `.assets`, `.bundle`) within a folder.
2.  **APK Mode**: Extracts an `.apk` file, modifies the assets inside, and then repacks it into a new, installable `.apk` file.

<img width="1604" height="1264" alt="image" src="https://github.com/user-attachments/assets/69d803a7-abbd-4e3b-95e6-f57b8f0613eb" />


## Features

-   **Automatic Shader Detection**: Scans folders or individual asset files to find all shaders.
-   **Mosaic Shader Auto-Selection**: Automatically identifies and selects common mosaic shaders based on keywords.
-   **Shader Replacement Suggestion**: Intelligently suggests a replacement shader for a mosaic shader by finding the most likely non-mosaic version.
-   **Demosaic (colMask Edit)**: Sets the `colMask` property of selected shaders to 0, effectively disabling the mosaic effect.
-   **Shader Replacement**: Allows replacing a problematic shader with a different, working one (e.g., replacing a mosaic shader with a standard unlit shader).
-   **Environment Check for APK Mode**: Automatically checks if Java and `uber-apk-signer.jar` are available and warns the user if they are missing.
-   **Two Operating Modes**:
    -   **Normal Mode**: Works with folders containing raw asset files (`.assets`, `.bundle`, etc.).
    -   **APK Mode**: If a folder contains only `.apk` files, the tool automatically switches to APK mode, handling extraction and repacking.
-   **User-Friendly GUI**: Provides a graphical interface to view, filter, and select shaders for modification.
-   **File Backup**: Automatically creates `.bak` files for original assets before modification in Normal Mode.
-   **Read-Only Fallback for Very Large Bundles**: If a bundle (e.g. a multi-GiB `data.unity3d`) cannot be loaded into memory, the tool scans it with block streaming in **read-only mode**. Its shaders are listed with a `(read-only)` file label and the mode is reported in the log.
-   **Size-Preserving Patch for Read-Only Bundles**: `colMask edit 0` on a read-only item is written back without loading the bundle into RAM: only the 128 KiB blocks containing the changed bytes are recompressed, every other block is copied verbatim, and the new bundle is re-read and verified before it replaces the original. Shader replacement is not available for read-only items.

## Requirements

### 1. Python
-   Python 3.6+

### 2. Python Libraries
Install the required libraries using pip:
```shell
pip install UnityPy tkinterdnd2 packaging
```

### 3. For APK Mode
-   **Java**: Java 8 (JRE or JDK) or higher must be installed and configured in your system's `PATH`. You can verify this by opening a terminal/command prompt and typing `java -version`.
-   **uber-apk-signer**:
    1.  Download the latest `uber-apk-signer.jar` from the official releases page.
    2.  Place the downloaded `.jar` file in the **same directory** as `demosaic colMask.py`.

## How to Use

1.  **Run the Script**:
    ```shell
    python "demosaic colMask.py"
    ```

2.  **Select a Folder**:
    -   **Drag and drop** a folder or a supported file (`.apk`, `.assets`, `.unity3d`, etc.) anywhere onto the program window.
    -   **Double-click** the "Path" text box to open a folder selection dialog.

3.  **Automatic Scan & Mode Detection**:
    -   Once a folder is selected, the tool automatically scans its contents.
    -   If `.assets` files are found, it operates in **Normal Mode**.
    -   If only `.apk` files are found, it switches to **APK Mode**, automatically extracts the first APK found, and scans the assets inside.

4.  **Select Shaders**:
    -   The "Available Shaders" list will be populated. Mosaic-like shaders are automatically moved to the "Selected Shaders" list.
    -   You can manually move shaders between the two lists by double-clicking them.
    -   Use the "filter" box to search for specific shaders by name.

5.  **Process Shaders**:
    -   **To Demosaic**: Ensure the desired shaders are in the "Selected Shaders" list. The default action is to edit `colMask`.
    -   **To Replace**: Right-click a shader in the "Selected Shaders" list and choose "Replace with...". A new window will appear where you can select a source shader from the "Available Shaders" list.

6.  **Start Processing**:
    -   Click the **"Start Demosaic"** button.
    -   The tool will process all shaders in the "Selected Shaders" list according to their status (`-> colMask edit 0` or `-> [Replaced Shader Name]`).

7.  **Check Results**:
    -   **Normal Mode**: The original asset files will be modified. Backup files with a `.bak` extension will be created in the same directory (if the "Backup File" option is checked).
    -   **APK Mode**: A new APK file with a `_mod.apk` suffix will be created in the same directory as the original APK. You can then install this modified APK on an Android device.

## Building a Standalone Executable (Optional)

### Recommended: `build.bat` (Windows)

Games often require a recent UnityPy, so the build script **updates UnityPy first** and then builds and verifies the result:

```shell
build.bat             # update UnityPy to the latest release, then build
build.bat /noupdate   # build with the currently installed UnityPy (reproducible build)
build.bat /icon       # also regenerate the icon (.ico / .png) before building
build.bat /noverify   # skip the final "bundled UnityPy version" check
```

Steps performed by `build.bat`:

1. `python -m pip install --upgrade unitypy` (prints the version before/after the update)
2. installs `requirements.txt` (runtime) and `requirements-build.txt` (`pyinstaller`, `pillow`)
3. (optional) `python make_icon.py`
4. `python -m PyInstaller --noconfirm --clean "demosaic colMask.spec"` → `dist/demosaic colMask v<APP_VERSION>.exe`
5. `python verify_bundled_unitypy.py` — reads the PYZ archive inside the built exe and fails the build if the bundled UnityPy version differs from the installed one

> UnityPy can introduce breaking changes in minor releases (see its own README). `build.bat` therefore upgrades UnityPy on every build. Use `build.bat /noupdate`, or pin the version in `requirements.txt`, when you need a reproducible build.

### Manual build

```shell
python -m pip install -r requirements.txt -r requirements-build.txt
python -m pip install --upgrade unitypy   # optional: use the latest UnityPy
python make_icon.py                       # (optional) regenerate demosaic colMask.ico / .png
python -m PyInstaller --noconfirm --clean "demosaic colMask.spec"
python verify_bundled_unitypy.py          # (optional) check the bundled UnityPy version
```

- `APP_VERSION` in `demosaic colMask.py` is the single source of truth for the version: it is shown in the window title and read by the spec file to name the executable.
- The executable icon is set by `icon=` in `demosaic colMask.spec`.
- The window (title bar / taskbar) icon is loaded at runtime from the bundled `demosaic colMask.ico` (`get_resource_path()` in the script).

## Important Notes

-   **Bundles that are too large for memory are scanned read-only.** When UnityPy cannot load a bundle (out-of-memory, e.g. a 5+ GiB `data.unity3d`), the tool falls back to a block-streaming scan and logs that the file is handled in **READ-ONLY mode**. Its shaders show `(read-only)` in the **File** column. `colMask edit 0` (demosaic) is still applied: the tool recompresses only the 128 KiB blocks that contain the changed bytes, copies all other blocks verbatim, re-reads the result to verify it, and only then replaces the original (a `.bak` is kept when **Backup File** is checked). `Replace with...` changes the file size and is therefore not available for read-only items.
-   Modifying shaders can sometimes lead to broken or invisible graphics. Always use the backup files to restore the original state if something goes wrong.
-   Some asset files may be protected or have an unsupported format, which could cause errors during scanning or saving.
-   In APK mode, the repacked APK is signed with a generic **debug key**.
