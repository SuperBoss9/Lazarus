# Rebuild the original SVG polygons as antialiased PNG frames and a PNG-backed ICO.
# Uses only Windows System.Drawing; no downloads or third-party tools.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
[xml]$svg = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'lazarus.svg') -Raw
$frames = @()
$sizes = @(16, 20, 24, 28, 32, 40, 48, 56, 64, 96, 128, 256)
foreach ($size in $sizes) {
    $scale = 4
    $large = New-Object Drawing.Bitmap(($size*$scale), ($size*$scale))
    $g = [Drawing.Graphics]::FromImage($large)
    try {
        $g.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $g.ScaleTransform(($size*$scale/64.0), ($size*$scale/64.0))
        foreach ($polygon in $svg.svg.polygon) {
            [Drawing.PointF[]]$points = @($polygon.points.Split(' ') | ForEach-Object {
                $xy = $_.Split(',')
                $px = [single]::Parse($xy[0], [Globalization.CultureInfo]::InvariantCulture)
                $py = [single]::Parse($xy[1], [Globalization.CultureInfo]::InvariantCulture)
                New-Object Drawing.PointF($px, $py)
            })
            $brush = New-Object Drawing.SolidBrush([Drawing.ColorTranslator]::FromHtml($polygon.fill))
            try { $g.FillPolygon($brush, $points) } finally { $brush.Dispose() }
        }
    } finally { $g.Dispose() }
    $bitmap = New-Object Drawing.Bitmap($size, $size)
    $g = [Drawing.Graphics]::FromImage($bitmap)
    try {
        $g.InterpolationMode = [Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
        $g.DrawImage($large, 0, 0, $size, $size)
    } finally { $g.Dispose(); $large.Dispose() }
    $stream = New-Object IO.MemoryStream
    try {
        $bitmap.Save($stream, [Drawing.Imaging.ImageFormat]::Png)
        $frames += ,$stream.ToArray()
        if ($size -eq 256) { $bitmap.Save((Join-Path $PSScriptRoot 'lazarus.png'), [Drawing.Imaging.ImageFormat]::Png) }
    } finally { $bitmap.Dispose(); $stream.Dispose() }
}
$file = [IO.File]::Create((Join-Path $PSScriptRoot 'lazarus.ico'))
$writer = New-Object IO.BinaryWriter($file)
try {
    $writer.Write([uint16]0); $writer.Write([uint16]1); $writer.Write([uint16]$sizes.Count)
    $offset = 6 + 16*$sizes.Count
    for ($i = 0; $i -lt $sizes.Count; $i++) {
        $dimension = if ($sizes[$i] -eq 256) { 0 } else { $sizes[$i] }
        $writer.Write([byte]$dimension); $writer.Write([byte]$dimension)
        $writer.Write([uint16]0); $writer.Write([uint16]1); $writer.Write([uint16]32)
        $writer.Write([uint32]$frames[$i].Length); $writer.Write([uint32]$offset)
        $offset += $frames[$i].Length
    }
    foreach ($frame in $frames) { $writer.Write([byte[]]$frame) }
} finally { $writer.Dispose() }