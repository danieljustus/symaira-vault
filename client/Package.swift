// swift-tools-version: 6.0
import Foundation
import PackageDescription

// Dependabot loads this manifest in a clean checkout where the git-ignored
// XCFramework build output is absent. Declare the binary target only when the
// file exists; a local build with the framework keeps the same target graph.
let vaultCoreFrameworkPath = ".build/mobilecore/SymvaultFFI.xcframework"
let hasVaultCoreFramework = FileManager.default.fileExists(
    // Context.packageDirectory, not the cwd: xcodebuild -project evaluates the
    // manifest from another working directory.
    atPath: Context.packageDirectory + "/" + vaultCoreFrameworkPath
)

let package = Package(
    name: "SymvaultClient",
    defaultLocalization: "en",
    platforms: [
        .macOS(.v14),
        .iOS(.v17),
    ],
    products: [
        .library(name: "SymvaultKit", targets: ["SymvaultKit"]),
        .library(name: "SymvaultFeature", targets: ["SymvaultFeature"]),
        .library(name: "SymvaultIOS", targets: ["SymvaultIOS"]),
        .library(name: "SymvaultFFI", targets: ["SymvaultFFI"]),
    ],
    dependencies: [
        .package(url: "https://github.com/danieljustus/symaira-corekit.git", exact: "0.29.0"),
    ],
    targets: [
        // Rust vault core (crates/symvault-ffi): the XCFramework built by
        // scripts/build-vaultcore.sh (ios-arm64, ios-arm64-simulator,
        // macos-arm64). It is git-ignored build output. Its `CSymvaultFFI`
        // module is the C header; ADR 0031. Declared below only when present.
        // Swift wrapper over the C ABI. Its sources are a real copy of the
        // reviewed wrapper in crates/symvault-ffi/swift/Sources/SymvaultFFI:
        // SwiftPM does not accept a target path outside the package root, and a
        // tracked symlink here would be an unsafe checkout path for consumers
        // (#1676). `make ffi-wrapper-drift-check` keeps the copy byte-identical
        // (`make ffi-wrapper-sync` refreshes it); edit the crate copy, never
        // this one.
        .target(
            name: "SymvaultFFI",
            dependencies: hasVaultCoreFramework ? ["CSymvaultFFI"] : [],
            path: "Sources/SymvaultFFI",
            linkerSettings: [
                .linkedLibrary("iconv"),
                .linkedFramework("Security"),
                .linkedFramework("CoreFoundation"),
                .linkedFramework("Foundation"),
                .linkedFramework("LocalAuthentication"),
                .linkedFramework("UIKit", .when(platforms: [.iOS])),
            ]
        ),
        .target(
            name: "SymvaultKit",
            dependencies: [
                .product(name: "SymairaCLIRunner", package: "symaira-corekit"),
                .product(name: "SymairaToolKit", package: "symaira-corekit"),
                // Install-method and asset rules of the macOS update check
                // (#1669); the app itself wires AppUpdateChecker.
                .product(name: "SymairaUpdateCheck", package: "symaira-corekit"),
                .target(name: "SymvaultFFI", condition: .when(platforms: [.iOS])),
            ]
        ),
        .target(
            name: "SymvaultFeature",
            dependencies: [
                "SymvaultKit",
                .product(name: "SymairaTheme", package: "symaira-corekit"),
                .product(name: "SymairaUpdateCheck", package: "symaira-corekit"),
            ],
            // English source, German translations (Localizable.xcstrings).
            resources: [.process("Resources")]
        ),
        .testTarget(
            name: "SymvaultKitTests",
            dependencies: ["SymvaultKit"]
        ),
        .target(
            name: "SymvaultIOS",
            dependencies: ["SymvaultFFI"],
            path: "Sources/SymvaultIOS",
            exclude: [
                // App-bundle resource (see project.yml); not a SwiftPM resource.
                "PrivacyInfo.xcprivacy",
                // App-bundle String Catalog, compiled by the app target.
                "Localizable.xcstrings",
                "ApprovalsListView.swift",
                "EnrollView.swift",
                "EntryDetailView.swift",
                "EntryListView.swift",
                "PairingScanView.swift",
                "SymvaultApp.swift",
                "UnlockView.swift",
                "VaultStore.swift",
                "VaultIdentitySettingsView.swift",
                "SyncedGateDisplay.swift",
            ]
        ),
        .testTarget(
            name: "SymvaultIOSTests",
            dependencies: ["SymvaultIOS", "SymvaultFFI"]
        ),
    ]
)

if hasVaultCoreFramework {
    // Keep the binary target first, as it was before the guard.
    package.targets.insert(
        .binaryTarget(name: "CSymvaultFFI", path: vaultCoreFrameworkPath),
        at: 0
    )
}
