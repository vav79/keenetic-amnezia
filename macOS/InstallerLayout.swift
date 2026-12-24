import AppKit

// Retina and standard Finder layouts. Keep these coordinates in sync with disk-image.py.
let folder=URL(fileURLWithPath:CommandLine.arguments[1],isDirectory:true)
let version=CommandLine.arguments[2], build=CommandLine.arguments[3], platform=CommandLine.arguments[4]
for scale in [1,2] {
    let width=640, height=380
    let bitmap=NSBitmapImageRep(bitmapDataPlanes:nil,pixelsWide:width*scale,pixelsHigh:height*scale,
        bitsPerSample:8,samplesPerPixel:4,hasAlpha:true,isPlanar:false,colorSpaceName:.deviceRGB,
        bytesPerRow:0,bitsPerPixel:0)!
    bitmap.size=NSSize(width:width,height:height)
    NSGraphicsContext.saveGraphicsState()
    let context=NSGraphicsContext(bitmapImageRep:bitmap)!
    NSGraphicsContext.current=context
    let rect=NSRect(x:0,y:0,width:width,height:height)
    NSColor(srgbRed:0.967,green:0.98,blue:0.982,alpha:1).setFill()
    rect.fill()
    func center(_ text:String, _ size:CGFloat, _ weight:NSFont.Weight, _ top:CGFloat, _ ink:NSColor) {
        let line=NSAttributedString(string:text,attributes:[.font:NSFont.systemFont(ofSize:size,weight:weight),.foregroundColor:ink])
        precondition(line.size().width<rect.width-36)
        line.draw(at:NSPoint(x:((rect.width-line.size().width)/2).rounded(),y:(rect.height-top-line.size().height).rounded()))
    }
    let ink=NSColor(srgbRed:0.08,green:0.16,blue:0.185,alpha:1)
    let secondary=NSColor(srgbRed:0.25,green:0.33,blue:0.36,alpha:1)
    let teal=NSColor(srgbRed:0.0,green:0.43,blue:0.40,alpha:1)
    center("Установка «ДомСети»",28,.bold,32,ink)
    center("Перетащите приложение в папку «Программы»",16,.regular,77,secondary)
    center("Версия \(version)   ·   Сборка \(build)   ·   \(platform)",13,.medium,333,secondary)
    let arrow=NSBezierPath()
    arrow.lineCapStyle = .round
    arrow.lineJoinStyle = .round
    arrow.lineWidth=4
    let y:CGFloat=181
    arrow.move(to:NSPoint(x:292,y:y));arrow.line(to:NSPoint(x:348,y:y))
    arrow.move(to:NSPoint(x:334,y:y+14));arrow.line(to:NSPoint(x:348,y:y));arrow.line(to:NSPoint(x:334,y:y-14))
    teal.setStroke();arrow.stroke()
    NSGraphicsContext.restoreGraphicsState()
    let file=scale==1 ? "install.png" : "install@2x.png"
    try bitmap.representation(using:.png,properties:[:])!.write(to:folder.appendingPathComponent(file))
}
