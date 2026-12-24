// Run from the project root on macOS with swift Windows/Icon.swift.
// Produce all Windows shell resolutions from a single vector drawing.
import AppKit

let sizes = [16,20,24,32,40,48,64,128,256]
func render(_ size: Int) -> Data {
    let s = CGFloat(size)
    let bitmap = NSBitmapImageRep(bitmapDataPlanes:nil,pixelsWide:size,pixelsHigh:size,
        bitsPerSample:8,samplesPerPixel:4,hasAlpha:true,isPlanar:false,
        colorSpaceName:.deviceRGB,bytesPerRow:0,bitsPerPixel:0)!
    let ctx=NSGraphicsContext(bitmapImageRep: bitmap)!.cgContext
    func rgb(_ v: Int,_ alpha: CGFloat = 1) -> CGColor {
        CGColor(srgbRed:CGFloat(v>>16)/255,green:CGFloat((v>>8)&255)/255,
                blue:CGFloat(v&255)/255,alpha:alpha)
    }
    ctx.scaleBy(x:s/100, y:s/100)
    let tile=CGPath(roundedRect:CGRect(x:1,y:1,width:98,height:98),cornerWidth:24,
                    cornerHeight:24,transform:nil)
    ctx.addPath(tile)
    ctx.clip()
    let g=CGGradient(colorsSpace:CGColorSpace(name:CGColorSpace.sRGB)!,
        colors:[rgb(0x10B7AB),rgb(0x00767E),rgb(0x103953)] as CFArray,
        locations:[0,0.54,1])!
    ctx.drawLinearGradient(g,start:CGPoint(x:18,y:105),end:CGPoint(x:80,y:0),
                           options:[.drawsBeforeStartLocation,.drawsAfterEndLocation])
    if size >= 32 {
        ctx.addPath(tile)
        ctx.setLineWidth(2.0)
        ctx.setStrokeColor(rgb(0xCDFFF9,0.35))
        ctx.strokePath()
    }
    let small = size <= 20
    ctx.setLineWidth(small ? 8.5 : 6.7)
    ctx.setStrokeColor(rgb(0xFFFFFF))
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)
    ctx.move(to:CGPoint(x:16,y:54))
    ctx.addLine(to:CGPoint(x:45.5,y:80))
    ctx.addQuadCurve(to:CGPoint(x:54.5,y:80),control:CGPoint(x:50,y:84))
    ctx.addLine(to:CGPoint(x:84,y:54))
    ctx.strokePath()
    for sign:CGFloat in [-1,1] {
        ctx.move(to:CGPoint(x:50+27*sign,y:59))
        ctx.addLine(to:CGPoint(x:50+27*sign,y:26))
        ctx.addQuadCurve(to:CGPoint(x:50+19*sign,y:18),control:CGPoint(x:50+27*sign,y:18))
        ctx.addLine(to:CGPoint(x:50+12*sign,y:18))
        ctx.strokePath()
    }
    ctx.setStrokeColor(rgb(0xA4FFF0))
    ctx.setFillColor(rgb(0xA4FFF0))
    ctx.setLineWidth(small ? 7.5 : 5.2)
    for r:CGFloat in (small ? [18] : [24,14]) {
        ctx.addArc(center:CGPoint(x:50,y:small ? 30:31),radius:r,startAngle:.pi*0.28,endAngle:.pi*0.72,clockwise:false)
        ctx.strokePath()
    }
    let radius:CGFloat = small ? 6.0 : 4.5
    ctx.fillEllipse(in:CGRect(x:50-radius,y:(small ? 30:31)-radius,width:2*radius,height:2*radius))
    return bitmap.representation(using:.png,properties:[:])!
}
if CommandLine.arguments.count == 3 && CommandLine.arguments[1] == "--msix" {
    let dir = URL(fileURLWithPath:CommandLine.arguments[2], isDirectory:true)
    try FileManager.default.createDirectory(at:dir, withIntermediateDirectories:true)
    for (name,px) in [("Square44x44Logo",44),("Square150x150Logo",150),("StoreLogo",50)] {
        for scale in [1,2,4] {
            let suffix = scale == 1 ? "" : ".scale-" + String(scale*100)
            try render(px*scale).write(to:dir.appendingPathComponent(name+suffix+".png"))
        }
    }
    exit(0)
}
let images = sizes.map(render)
var icon=Data()
func field(_ v:Int,_ size:Int) {
    for k in 0..<size {icon.append(UInt8(truncatingIfNeeded:v >> (8*k)))}
}
field(0,2);field(1,2);field(sizes.count,2)
var pos=6+sizes.count*16
for i in sizes.indices {
    field(sizes[i],1);field(sizes[i],1);field(0,2);field(1,2);field(32,2)
    field(images[i].count,4);field(pos,4);pos+=images[i].count
}
for image in images {icon.append(image)}
try icon.write(to:URL(fileURLWithPath:"Windows/DomSet.ico"),options:.atomic)
if let preview=CommandLine.arguments.dropFirst().first {
    try images.last!.write(to:URL(fileURLWithPath:preview))
}
