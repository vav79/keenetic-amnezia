using System;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Microsoft.Win32;

namespace DomSet
{
partial class MainWindow
{
    // Use the Windows app preference when the window opens. Never write system settings.
    Brush paper = ColorOf("#FFFFFF"), rail = ColorOf("#F0F1F3"), line = ColorOf("#DADCE0"),
          soft = ColorOf("#E7E9ED"), selectedFill = ColorOf("#D2EBE6"), strongFill = ColorOf("#006E65"),
          onStrong = ColorOf("#FFFFFF"), amber = ColorOf("#914300"), focus = ColorOf("#005CBA"),
          fieldEdge = ColorOf("#767B84");
    bool dark, contrast;
    ControlTemplate roundedButton;
    void Appearance()
    {
        contrast = SystemParameters.HighContrast;
        try {
            dark = !contrast && Registry.GetValue(
                @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                "AppsUseLightTheme", 1) is int v && v == 0;
        } catch { dark = false; }
        if (contrast) {
            bg = rail = paper = soft = SystemColors.WindowBrush;
            ink = gray = teal = warn = amber = line = fieldEdge = SystemColors.WindowTextBrush;
            focus = SystemColors.HighlightBrush;
            strongFill = SystemColors.HighlightBrush;
            onStrong = SystemColors.HighlightTextBrush;
            selectedFill = bg;
        } else if (dark) {
            bg = ColorOf("#1E1E20"); rail = ColorOf("#272729"); paper = ColorOf("#2C2C2E");
            ink = ColorOf("#F4F4F6"); gray = ColorOf("#C1C1C8"); teal = ColorOf("#63DCCE");
            soft = ColorOf("#39393D"); line = ColorOf("#49494E"); selectedFill = ColorOf("#214744");
            warn = ColorOf("#FF9990"); amber = ColorOf("#FFC16C"); focus = ColorOf("#8BC9FF");
            fieldEdge = ColorOf("#94949C");
        }
        Foreground = ink;
        UseLayoutRounding = true;
        SnapsToDevicePixels = true;
        TextOptions.SetTextFormattingMode(this, TextFormattingMode.Display);
        roundedButton = MakeButtonTemplate();
        // Keep native keyboard, screen reader and text editing semantics.
        foreach (var type in new [] { typeof(CheckBox), typeof(Expander), typeof(TextBox), typeof(PasswordBox) }) {
            var style = new Style(type);
            style.Setters.Add(new Setter(Control.ForegroundProperty, ink));
            if (type == typeof(TextBox) || type == typeof(PasswordBox)) {
                style.Setters.Add(new Setter(Control.BackgroundProperty, paper));
                style.Setters.Add(new Setter(Control.BorderBrushProperty, fieldEdge));
                style.Setters.Add(new Setter(Control.BorderThicknessProperty, gap(1)));
                style.Setters.Add(new Setter(type == typeof(TextBox) ? TextBox.CaretBrushProperty :
                                              PasswordBox.CaretBrushProperty, ink));
                var active = new Trigger { Property = IsKeyboardFocusWithinProperty, Value = true };
                active.Setters.Add(new Setter(Control.BorderBrushProperty, focus));
                style.Triggers.Add(active);
            }
            Resources[type] = style;
        }
    }

    ControlTemplate MakeButtonTemplate()
    {
        var template = new ControlTemplate(typeof(Button));
        var outer = new FrameworkElementFactory(typeof(Border), "focusRing");
        outer.SetValue(Border.CornerRadiusProperty, new CornerRadius(10));
        outer.SetValue(Border.BorderThicknessProperty, gap(2));
        outer.SetValue(Border.BorderBrushProperty, Brushes.Transparent);
        var face = new FrameworkElementFactory(typeof(Border), "face");
        face.SetValue(Border.CornerRadiusProperty, new CornerRadius(8));
        face.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
        face.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
        face.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
        face.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));
        var label = new FrameworkElementFactory(typeof(ContentPresenter));
        label.SetValue(HorizontalAlignmentProperty, new TemplateBindingExtension(Control.HorizontalContentAlignmentProperty));
        label.SetValue(VerticalAlignmentProperty, VerticalAlignment.Center);
        face.AppendChild(label);
        outer.AppendChild(face);
        template.VisualTree = outer;
        var hover = new Trigger { Property = IsMouseOverProperty, Value = true };
        hover.Setters.Add(new Setter(Border.BorderBrushProperty, fieldEdge, "face"));
        template.Triggers.Add(hover);
        var pressed = new Trigger { Property = System.Windows.Controls.Button.IsPressedProperty, Value = true };
        pressed.Setters.Add(new Setter(Border.BorderBrushProperty, ink, "face"));
        template.Triggers.Add(pressed);
        var active = new Trigger { Property = IsKeyboardFocusedProperty, Value = true };
        active.Setters.Add(new Setter(Border.BorderBrushProperty, focus, "focusRing"));
        template.Triggers.Add(active);
        var disabled = new Trigger { Property = IsEnabledProperty, Value = false };
        disabled.Setters.Add(new Setter(OpacityProperty, contrast ? 1.0 : 0.60, "face"));
        template.Triggers.Add(disabled);
        return template;
    }

    // One 24-unit stroke grid for all symbols. Buttons keep a textual automation name.
    static string Outline(string key)
    {
        switch (key) {
        case "brand": return "M2 10 L12 2 L22 10 M4 9 V21 H9 M20 9 V21 H15 M7 12 Q12 8 17 12 M9.5 15 Q12 13 14.5 15 M12 18 H12.1";
        case "grid": return "M3 3 H10 V10 H3 Z M14 3 H21 V10 H14 Z M3 14 H10 V21 H3 Z M14 14 H21 V21 H14 Z";
        case "transfer": return "M4 3 H14 L19 8 V12 M14 3 V9 H19 M4 3 V21 H10 M14 16 V14 A2.5 2.5 0 0 1 19 14 V16 M12 16 H21 V22 H12 Z";
        case "globe": return "M12 2 A10 10 0 1 1 11.99 2 M2 12 H22 M12 2 C6 7 6 17 12 22 C18 17 18 7 12 2";
        case "router": return "M4 12 H20 Q22 12 22 14 V18 Q22 20 20 20 H4 Q2 20 2 18 V14 Q2 12 4 12 M6 16 H6.4 M10 16 H10.4 M16 16 H18 M8 8 Q12 4 16 8 M5 5 Q12 -1 19 5";
        case "shield": return "M12 2 L21 6 V11 Q21 18 12 22 Q3 18 3 11 V6 Z M8 12 L11 15 L16 9";
        case "vpn": return "M12 2 L21 6 V11 Q21 18 12 22 Q3 18 3 11 V6 Z M9 10 V9 A3 3 0 0 1 15 9 V10 M8 10 H16 V16 H8 Z";
        case "clients": return "M12 16 H3 V4 H18 V7 M6 20 H11 M9 16 V20 M15 10 H22 V21 H15 Z";
        case "warning": return "M11 4 Q12 2 13 4 L22 20 H2 Z M12 9 V14 M12 17 V17.4";
        case "refresh": return "M20 9 A8.5 8.5 0 1 0 20 15 M20 3 V9 H14";
        case "history": return "M3 9 A9 9 0 1 1 4 17 M3 3 V9 H9 M12 7 V12 L16 14";
        case "clock": return "M12 2 A10 10 0 1 1 11.99 2 M12 6 V12 L16 14";
        case "add": return "M12 4 V20 M4 12 H20";
        case "lock": return "M7 10 V7 A5 5 0 0 1 17 7 V10 M5 10 H19 V21 H5 Z M12 14 V17";
        case "file": return "M4 3 H14 L19 8 V11 M14 3 V9 H19 M4 3 V21 H10 M15 12 A4 4 0 1 1 14.99 12 M18 19 L21 22";
        case "search": return "M10 3 A7 7 0 1 1 9.99 3 M15 15 L21 21";
        case "network": return "M9 2 H15 V8 H9 Z M12 8 V12 M5 16 V12 H19 V16 M2 16 H8 V22 H2 Z M16 16 H22 V22 H16 Z";
        case "box": return "M3 7 L12 2 L21 7 V17 L12 22 L3 17 Z M3 7 L12 12 L21 7 M12 12 V22";
        case "stop": return "M12 2 A10 10 0 1 1 11.99 2 M8 8 H16 V16 H8 Z";
        default: return "M12 2 A10 10 0 1 1 11.99 2 M7 12 L11 16 L17 9";
        }
    }
    FrameworkElement Symbol(string key, Brush color, double size = 17)
    {
        var path = new System.Windows.Shapes.Path {
            Data = Geometry.Parse(Outline(key)), Stroke = color, StrokeThickness = 1.8,
            StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round,
            StrokeLineJoin = PenLineJoin.Round, Width = 24, Height = 24
        };
        var icon = new Viewbox { Width = size, Height = size, Child = path,
                                 VerticalAlignment = VerticalAlignment.Center, IsHitTestVisible = false };
        return icon;
    }
    TextBlock Caption(string value, int size, Brush color, bool weight = false)
    {
        var text = Text(value, size, color, weight);
        text.Margin = gap(0);
        text.VerticalAlignment = VerticalAlignment.Center;
        return text;
    }
    static void DockIn(DockPanel panel, UIElement child, Dock side)
    {
        DockPanel.SetDock(child,side);
        panel.Children.Add(child);
    }
    DockPanel LabeledSymbol(string icon, string label, Brush color, int size = 14, bool weight = false)
    {
        var row = new DockPanel();
        var symbol = Symbol(icon,color,size + 3);
        symbol.Margin = new Thickness(0,0,8,0);
        DockIn(row,symbol,Dock.Left);
        row.Children.Add(Caption(label,size,color,weight));
        return row;
    }
    void SetIconLabel(Button b, string key, string name, bool iconOnly = false)
    {
        b.Content = iconOnly ? Symbol(key,b.Foreground,18) :
            (FrameworkElement)LabeledSymbol(key,name,b.Foreground,13,true);
        AutomationProperties.SetName(b,name);
        if (iconOnly) b.ToolTip = name;
    }
    Button Tool(string name, string icon, Action click, bool strong = false, bool iconOnly = false)
    {
        var b = Button(name,click,strong);
        SetIconLabel(b,icon,name,iconOnly);
        if (iconOnly) { b.Padding = gap(5); b.MinWidth = 34; }
        return b;
    }
    static ImageSource ApplicationIcon()
    {
        // A missing Windows imaging codec must not block opening the vault.
        try
        {
            using (var stream = typeof(MainWindow).Assembly.GetManifestResourceStream("DomSet.ico"))
            {
                if (stream == null) return null;
                var decoder = new IconBitmapDecoder(stream, BitmapCreateOptions.PreservePixelFormat, BitmapCacheOption.OnLoad);
                var best = decoder.Frames[0];
                foreach (var frame in decoder.Frames)
                    if (frame.PixelWidth > best.PixelWidth) best = frame;
                return best;
            }
        }
        catch (Exception e) when (e is System.IO.IOException || e is FormatException ||
                                  e is NotSupportedException || e is System.Runtime.InteropServices.COMException)
        {
            return null;
        }
    }
    Border Brand(int size)
    {
        if (!contrast && Icon != null) {
            var image = new Image {Source=Icon, Width=size, Height=size, IsHitTestVisible=false};
            RenderOptions.SetBitmapScalingMode(image,BitmapScalingMode.HighQuality);
            return new Border {Width=size,Height=size,Child=image};
        }
        return new Border { Background = strongFill, Width = size, Height = size,
            CornerRadius = new CornerRadius(size * .28), Child = Symbol("brand",onStrong,size*.69) };
    }
    Border Divider()
    {
        return new Border { Height = 1, Background = line, Margin = new Thickness(0,7,0,7) };
    }
    void Selected(Button b, bool current)
    {
        b.Background = current ? selectedFill : Brushes.Transparent;
        b.Foreground = current ? teal : ink;
        b.BorderBrush = contrast ? ink : Brushes.Transparent;
        b.FontWeight = current ? FontWeights.Bold : FontWeights.Normal;
        AutomationProperties.SetItemStatus(b,current ? "Выбрано" : "");
    }
}
}
