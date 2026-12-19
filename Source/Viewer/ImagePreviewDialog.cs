namespace Cipherazzi.Viewer;

// Shows a picture from a message body at its own size when it fits, and scaled down to fit otherwise.
internal sealed class ImagePreviewDialog : Form
{
    private readonly PictureBox picture = new()
    {
        Dock = DockStyle.Fill,
        Margin = Padding.Empty,
        AccessibleName = "Image Preview"
    };

    public Size ImageSize => picture.Image?.Size ?? Size.Empty;

    public ImagePreviewDialog(Image image, string caption, Font font)
    {
        Text = caption;
        Font = font;
        AutoScaleMode = AutoScaleMode.Dpi;
        AutoScaleDimensions = new SizeF(UiTheme.DefaultDpi, UiTheme.DefaultDpi);
        ClientSize = new Size(640, 480);
        MinimumSize = new Size(360, 260);
        StartPosition = FormStartPosition.CenterParent;
        MinimizeBox = MaximizeBox = false;
        ShowInTaskbar = false;
        Padding = new Padding(12);
        picture.Image = image;
        UiLayout.ShowPreviewContent(this, picture,
            "Resize the window to fit the image. Small images stay at their original size.");
        picture.Resize += (_, _) => Fit();
        Fit();
    }

    // Small pictures stay at their own size instead of being blown up.
    private void Fit()
    {
        if (picture.Image is { } image)
            picture.SizeMode = image.Width <= picture.ClientSize.Width && image.Height <= picture.ClientSize.Height ?
                PictureBoxSizeMode.CenterImage : PictureBoxSizeMode.Zoom;
    }
}
