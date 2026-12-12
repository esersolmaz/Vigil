import SwiftUI
import UIKit

enum AppTab: Hashable { case dashboard, feed, inventory, apple, settings }

/// Uygulama genelindeki renkler ve kart stili.
enum Theme {
    static let accent = Color(light: 0x4B4FE0, dark: 0x8A8CFF)
    static let accent2 = Color(light: 0x0FA3B1, dark: 0x4FD6E0)

    // Durum renkleri: her zaman simge + metinle birlikte kullanılır.
    static let good = Color(light: 0x1E9E5A, dark: 0x3DD68C)
    static let warning = Color(light: 0xD97A00, dark: 0xFFB347)
    static let critical = Color(light: 0xD7263D, dark: 0xFF6B7A)

    /// Önem derecesi (sıralı) rampası: tek ton mavi. Açık temada ciddiyet koyulaşır,
    /// koyu temada açılaşır. Doğrulama: dataviz validateOrdinal, iki tema da geçti.
    static let severityRamp: [Color] = [
        Color(light: 0x84B9F3, dark: 0x1757AC), // Düşük
        Color(light: 0x338CED, dark: 0x257DE0), // Orta
        Color(light: 0x1B64BE, dark: 0x6AABF1), // Yüksek
        Color(light: 0x0E3D7E, dark: 0xCCE3FD), // Kritik
    ]
    static var severityNames: [String] {
        [String(localized: "Low"), String(localized: "Medium"), String(localized: "High"), String(localized: "Critical")]
    }

    static func severityIndex(_ score: Double) -> Int {
        switch score {
        case 9...: return 3
        case 7..<9: return 2
        case 4..<7: return 1
        default: return 0
        }
    }

    /// Satırlardaki puan rozeti için durum rengi.
    static func scoreColor(_ score: Double) -> Color {
        switch score {
        case 9...: return critical
        case 7..<9: return warning
        case 4..<7: return Color(light: 0x8A6D00, dark: 0xE8C547)
        default: return good
        }
    }
}

extension Color {
    init(light: UInt32, dark: UInt32) {
        self.init(UIColor { trait in
            let hex = trait.userInterfaceStyle == .dark ? dark : light
            return UIColor(red: CGFloat((hex >> 16) & 0xFF) / 255,
                           green: CGFloat((hex >> 8) & 0xFF) / 255,
                           blue: CGFloat(hex & 0xFF) / 255, alpha: 1)
        })
    }
}

/// Yumuşak mesh gradyan arka plan (sabit; pil tüketmez).
struct AuroraBackground: View {
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        MeshGradient(width: 3, height: 3, points: [
                [0, 0], [0.5, 0], [1, 0],
                [0, 0.5], [0.55, 0.4], [1, 0.5],
                [0, 1], [0.5, 1], [1, 1],
            ], colors: scheme == .dark ? [
                .init(hex: 0x1A1446), .init(hex: 0x10204A), .init(hex: 0x0B2A3A),
                .init(hex: 0x120E2E), .init(hex: 0x231A5C), .init(hex: 0x0A1A2A),
                .black, .black, .black,
            ] : [
                .init(hex: 0xDCDBFF), .init(hex: 0xE4ECFF), .init(hex: 0xD6F4F4),
                .init(hex: 0xF1EFFF), .init(hex: 0xE7E3FF), .init(hex: 0xEAF7F8),
                .init(hex: 0xF7F7FA), .init(hex: 0xF7F7FA), .init(hex: 0xF7F7FA),
            ])
        .ignoresSafeArea()
    }
}

extension Color {
    init(hex: UInt32) {
        self.init(red: Double((hex >> 16) & 0xFF) / 255, green: Double((hex >> 8) & 0xFF) / 255, blue: Double(hex & 0xFF) / 255)
    }
}

extension View {
    /// iOS 26+ Liquid Glass kartı.
    func glassCard(cornerRadius: CGFloat = 24, tint: Color? = nil) -> some View {
        self
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .glassEffect(tint.map { .regular.tint($0.opacity(0.18)) } ?? .regular, in: .rect(cornerRadius: cornerRadius))
    }
}
