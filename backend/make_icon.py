import struct
dib = struct.pack('<IiiHHIIiiII', 40, 1, 1, 1, 32, 0, 4, 0, 0, 0, 0)
pixel = bytes([255,0,0,255])
mask = bytes([0,0,0,0])
image_data = dib + pixel + mask
header = struct.pack('<HHH', 0, 1, 1)
entry = struct.pack('<BBBBHHII', 1, 1, 0, 0, 1, 32, len(image_data), 22)
ico = header + entry + image_data
open(r'D:\vconverter\PHISHGUARD\src-tauri\icons\icon.ico','wb').write(ico)
print('done')