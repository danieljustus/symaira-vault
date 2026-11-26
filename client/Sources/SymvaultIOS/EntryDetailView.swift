import SwiftUI
import SymairaTheme

struct EntryDetailView: View {
    @EnvironmentObject private var store: VaultStore
    let path: String

    var body: some View {
        let entry = store.entries.first { $0.path == path }
        ScrollView {
            VStack(alignment: .leading, spacing: SymairaSpacing.large) {
                Text(verbatim: path).symairaText(.monoSmall).foregroundStyle(SymairaTokens.ink3)
                if let notice = store.valueNotice {
                    Text(notice).symairaText(.secondary)
                }
                if let entry {
                    SymairaFormSection(L("Fields")) {
                        ForEach(entry.fields) { field in
                            if field != entry.fields.first { SymairaFormDivider() }
                            row(field, entry: entry)
                        }
                    }
                } else {
                    Text(L("This entry is no longer available."))
                }
                if store.valueBusy { ProgressView(L("Waiting for approval…")) }
            }
            .padding(SymairaSpacing.xLarge)
        }
        .background(SymairaTokens.canvas)
        .navigationTitle(entry?.title ?? L("Entry"))
        .navigationBarTitleDisplayMode(.inline)
        .refreshable { await store.loadEntries() }
        .onDisappear { store.dismissValues() }
    }

    private func row(_ field: MobileVaultEntry.Field, entry: MobileVaultEntry) -> some View {
        let shown = store.revealed.flatMap { value in
            value.path == entry.path && value.version == entry.version && value.field == field.name ? value.value : nil
        }
        return HStack(alignment: .firstTextBaseline, spacing: SymairaSpacing.small) {
            VStack(alignment: .leading, spacing: SymairaSpacing.xSmall) {
                Text(verbatim: field.name).symairaText(.secondary)
                if let shown {
                    Text(verbatim: shown).symairaText(.mono).privacySensitive()
                } else {
                    Text(verbatim: "••••••••••••").symairaText(.mono).accessibilityLabel(L("Hidden value"))
                }
                if !field.revealable { Text(L("This field cannot be shown or copied.")).symairaText(.secondary) }
            }
            Spacer(minLength: SymairaSpacing.small)
            HStack {
                SymairaIconButton(shown == nil ? L("Show %@", field.name) : L("Hide %@", field.name),
                                  icon: shown == nil ? .visible : .hidden) {
                    if shown != nil { store.dismissValues() }
                    else { Task { await store.request(.reveal, field: field, entry: entry) } }
                }
                SymairaIconButton(L("Copy %@", field.name), icon: .copy) {
                    Task { await store.request(.copy, field: field, entry: entry) }
                }
            }
            .disabled(!field.revealable || store.valueBusy || store.isBusy)
        }
        .padding(.vertical, SymairaSpacing.small)
    }
}
