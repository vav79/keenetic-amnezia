import AppKit

// Render the existing ДомСеть mark directly at each native macOS resolution.
// The generous inset matches other app icons in Finder and the Dock.
let directory = URL(fileURLWithPath:CommandLine.arguments[1], isDirectory:true)
try FileManager.default.createDirectory(at:directory,withIntermediateDirectories:true)
for points in [16,32,128,256,512] {
    for scale in [1,2] {
        let size = points*scale
        let bitmap=NSBitmapImageRep(bitmapDataPlanes:nil,pixelsWide:size,pixelsHigh:size,
            bitsPerSample:8,samplesPerPixel:4,hasAlpha:true,isPlanar:false,
            colorSpaceName:.deviceRGB,bytesPerRow:0,bitsPerPixel:0)!
        let ctx=NSGraphicsContext(bitmapImageRep:bitmap)!.cgContext
        let side=CGFloat(size)
        let inset = points == 16 ? CGFloat(scale) : (side*0.09765625).rounded()
        let factor=(side-2*inset)/100
        ctx.translateBy(x:inset,y:inset)
        ctx.scaleBy(x:factor,y:factor)
        let base=CGPath(roundedRect:CGRect(x:0,y:0,width:100,height:100),cornerWidth:23,
                        cornerHeight:23,transform:nil)
        ctx.saveGState()
        ctx.setShadow(offset:CGSize(width:0,height:-side*0.011),blur:side*0.022,
                      color:CGColor(gray:0,alpha:0.23))
        ctx.addPath(base)
        ctx.setFillColor(CGColor(red:0,green:0.37,blue:0.36,alpha:1))
        ctx.fillPath()
        ctx.restoreGState()
        ctx.addPath(base)
        ctx.clip()
        let colors=[CGColor(red:0,green:0.37,blue:0.36,alpha:1),
                    CGColor(red:0.08,green:0.70,blue:0.63,alpha:1)] as CFArray
        let g=CGGradient(colorsSpace:CGColorSpaceCreateDeviceRGB(),colors:colors,locations:nil)!
        ctx.drawLinearGradient(g,start:CGPoint(x:65,y:0),end:CGPoint(x:35,y:100),
                               options:[.drawsBeforeStartLocation,.drawsAfterEndLocation])
        ctx.setLineWidth(points <= 16 ? 7 : points <= 32 ? 6 : 5)
        ctx.setStrokeColor(CGColor(gray:1,alpha:1))
        ctx.setLineCap(.round)
        let nodes=[CGPoint(x:25,y:69),CGPoint(x:75,y:69),CGPoint(x:50,y:28)]
        for i in nodes.indices {
            let p=nodes[i],q=nodes[(i+1)%nodes.count]
            ctx.strokeEllipse(in:CGRect(x:p.x-10,y:p.y-10,width:20,height:20))
            let dx=q.x-p.x,dy=q.y-p.y,ratio=10/hypot(dx,dy)
            ctx.move(to:CGPoint(x:p.x+ratio*dx,y:p.y+ratio*dy))
            ctx.addLine(to:CGPoint(x:q.x-ratio*dx,y:q.y-ratio*dy))
            ctx.strokePath()
        }
        let name="icon_\(points)x\(points)"+(scale==2 ? "@2x" : "")+".png"
        try bitmap.representation(using:.png,properties:[:])!.write(to:directory.appendingPathComponent(name))
    }
}
