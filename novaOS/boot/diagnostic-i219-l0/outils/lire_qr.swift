// SPDX-License-Identifier: MIT
// macOS : émet une ligne par QR NVL0 détecté dans des images locales
// (PNG des captures QEMU ou photos HEIC/JPEG). Rien n'est envoyé ailleurs.
// Deux détecteurs indépendants (Vision et CIDetector), sur l'image entière,
// ses moitiés et quarts, puis réduite : sur le banc, Vision manquait des
// symboles nets à modules de 8 px qu'il lit après réduction à 75 ou 50 %.
import Foundation
import Vision
import ImageIO
import CoreImage

// Révisions et unités de calcul variées : sur le Mac Intel du banc, le
// moteur neuronal de Vision échoue parfois (« E5RT ») et rend zéro symbole.
func vision(_ img: CGImage, _ o: CGImagePropertyOrientation) -> [String] {
    var out: [String] = []
    for rev in VNDetectBarcodesRequest.supportedRevisions.sorted(by: >) {
        for cpu in [true, false] {
            let r = VNDetectBarcodesRequest()
            r.revision = rev
            r.symbologies = [.qr]
            if cpu { r.usesCPUOnly = true }
            try? VNImageRequestHandler(cgImage: img, orientation: o).perform([r])
            out += (r.results ?? []).compactMap { $0.payloadStringValue }
            if !out.isEmpty { return out }
        }
    }
    return out
}

let detecteur = CIDetector(ofType: CIDetectorTypeQRCode, context: nil,
                           options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])
func coreImage(_ img: CGImage) -> [String] {
    (detecteur?.features(in: CIImage(cgImage: img)) ?? []).compactMap { ($0 as? CIQRCodeFeature)?.messageString }
}

func lire(_ url: URL) -> [String] {
    guard let src = CGImageSourceCreateWithURL(url as CFURL, nil),
          let img = CGImageSourceCreateImageAtIndex(src, 0, nil) else { return [] }
    var o = CGImagePropertyOrientation.up
    if let p = CGImageSourceCopyPropertiesAtIndex(src, 0, nil) as? [CFString: Any],
       let v = p[kCGImagePropertyOrientation] as? UInt32, let x = CGImagePropertyOrientation(rawValue: v) { o = x }
    var vues: [CGImage] = [img]
    let w = img.width, h = img.height
    for (nx, ny) in [(2, 1), (1, 2), (2, 2)] {
        for i in 0..<nx { for j in 0..<ny {
            let r = CGRect(x: i * w / nx, y: j * h / ny, width: w / nx, height: h / ny)
            if let c = img.cropping(to: r) { vues.append(c) }
        } }
    }
    for f in [0.75, 0.5] {
        let rw = Int(Double(w) * f), rh = Int(Double(h) * f)
        if let ctx = CGContext(data: nil, width: rw, height: rh, bitsPerComponent: 8, bytesPerRow: 0,
                               space: CGColorSpaceCreateDeviceGray(), bitmapInfo: CGImageAlphaInfo.none.rawValue) {
            ctx.interpolationQuality = .high
            ctx.draw(img, in: CGRect(x: 0, y: 0, width: rw, height: rh))
            if let r = ctx.makeImage() { vues.append(r) }
        }
    }
    var out: [String] = []
    for v in vues { out += vision(v, o) + coreImage(v) }
    return out.filter { $0.hasPrefix("NVL0") }
}

var vus = Set<String>()
for a in CommandLine.arguments.dropFirst() {
    for s in lire(URL(fileURLWithPath: a)) where vus.insert(s).inserted { print(s) }
}
