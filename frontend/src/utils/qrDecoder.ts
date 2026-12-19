import jsQR from 'jsqr';
import QRCode from 'qrcode';

const MAX_QR_IMAGE_BYTES = 10 * 1024 * 1024; // 10 MB limit
const ALLOWED_QR_IMAGE_MIME_TYPES = new Set([
  'image/png',
  'image/jpeg',
  'image/jpg',
  'image/webp',
  'image/gif',
  'image/bmp',
]);
const ALLOWED_QR_IMAGE_EXTENSIONS = /\.(png|jpe?g|webp|gif|bmp)$/i;

/**
 * Decodes a QR code from an uploaded image File using client-side Canvas and jsQR.
 */
export const decodeQRFromImage = (file: File): Promise<string> => {
  return new Promise((resolve, reject) => {
    if (!file) {
      reject(new Error('No image file selected.'));
      return;
    }
    if (file.size <= 0 || file.size > MAX_QR_IMAGE_BYTES) {
      reject(new Error('QR image must be greater than 0 bytes and under 10 MB.'));
      return;
    }
    const mime = (file.type || '').toLowerCase();
    const isValidType = mime
      ? ALLOWED_QR_IMAGE_MIME_TYPES.has(mime)
      : ALLOWED_QR_IMAGE_EXTENSIONS.test(file.name);
    if (!isValidType) {
      reject(new Error('Unsupported QR image format. Please upload a PNG, JPEG, WebP, GIF, or BMP image.'));
      return;
    }
    const reader = new FileReader();
    reader.onload = (e) => {
      const img = new Image();
      img.onload = () => {
        const canvas = document.createElement('canvas');
        canvas.width = img.width;
        canvas.height = img.height;
        const ctx = canvas.getContext('2d');
        if (!ctx) {
          reject(new Error('Canvas 2D context is unavailable.'));
          return;
        }
        ctx.drawImage(img, 0, 0, img.width, img.height);
        const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        
        // Try standard decode
        let code = jsQR(imageData.data, imageData.width, imageData.height, {
          inversionAttempts: 'dontInvert',
        });

        // Retry with inverted contrast if first attempt fails
        if (!code || !code.data) {
          code = jsQR(imageData.data, imageData.width, imageData.height, {
            inversionAttempts: 'attemptBoth',
          });
        }

        if (code && code.data && code.data.trim()) {
          resolve(code.data.trim());
        } else {
          reject(new Error('No readable QR code found in this image. Please ensure the QR code is in focus, well-lit, and not clipped.'));
        }
      };
      img.onerror = () => reject(new Error('Failed to process image file.'));
      img.src = e.target?.result as string;
    };
    reader.onerror = () => reject(new Error('Failed to read file from disk.'));
    reader.readAsDataURL(file);
  });
};

/**
 * Generates an SVG or PNG data URL for displaying a pairing QR code on screen.
 */
export const generateQRCodeDataURL = async (text: string): Promise<string> => {
  try {
    return await QRCode.toDataURL(text, {
      width: 280,
      margin: 2,
      color: {
        dark: '#141416',
        light: '#ffffff'
      }
    });
  } catch (err) {
    console.error('Failed to generate QR code data URL:', err);
    throw err;
  }
};
