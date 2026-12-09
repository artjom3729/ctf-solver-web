"""Optional fixed QR inspection subprocess; called only by local native mode.
No external URLs, no executing decoded payload. Exits 3 if optional imports absent.
"""
import sys

def main():
    try:
        import cv2
        import numpy as np
        from PIL import Image
    except ImportError:
        return 3
    cv2.setNumThreads(1)
    Image.MAX_IMAGE_PIXELS=8_000_000
    try:
        with Image.open('artifact') as im:
            if im.width*im.height>8_000_000 or im.format not in ('PNG','JPEG','BMP','GIF','WEBP','TIFF'):
                return 4
            arr=np.array(im.convert('L'))
    except (OSError,ValueError,Image.DecompressionBombError):
        return 4
    detector=cv2.QRCodeDetector(); outputs=[]
    for img in (arr,):
        try:
            ok, decoded, _, _=detector.detectAndDecodeMulti(img)
            if ok: outputs.extend(x for x in decoded if x)
        except (cv2.error,AttributeError,UnicodeError):pass
        if not outputs:
            try:
                value,_,_=detector.detectAndDecode(img)
                if value:outputs.append(value)
            except (cv2.error,UnicodeError):pass
    for value in dict.fromkeys(outputs): print(value)
    return 0

if __name__=='__main__':raise SystemExit(main())
