# Cifrado de archivos para FTP

Este programa corresponde a la fase 2 del Laboratorio 2 de Ciberseguridad:
cifrar un archivo con AES antes de subirlo al FTP y descifrarlo despues de
descargarlo.

El objetivo es evitar que el contenido sensible viaje en texto plano cuando se
usa un servicio inseguro como FTP.

## 1 Instalacion en Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Si `python3 -m venv` no esta disponible en Ubuntu/Debian, instala primero el
paquete del entorno virtual:

```bash
sudo apt update
sudo apt install python3-venv
```

## 2 Como funciona

El programa usa cifrado simetrico con AES en modo EAX, siguiendo la documentacion
de PyCryptodome. La clave AES se genera como bytes aleatorios y se guarda en un
archivo local.

Proceso de subida:

1. Lee el archivo original.
2. Lee la clave AES desde el archivo de clave.
3. Genera un nonce aleatorio.
4. Cifra el contenido del archivo y genera un tag de autenticacion.
5. Sube al FTP solamente el archivo cifrado.

Proceso de descarga:

1. Descarga desde el FTP el archivo cifrado.
2. Extrae el nonce y el tag guardados en el archivo.
3. Lee la misma clave AES usada para cifrar.
4. Verifica la integridad y descifra el contenido.
5. Guarda el archivo original recuperado.

## 3 Generar clave AES

Antes de cifrar, genera una clave AES:

```bash
python3 main.py generate-key aes.key
```

Esa clave se debe conservar de forma segura. Si se pierde, no se podran descifrar
los archivos cifrados con ella.

## 4 Cifrar y descifrar localmente

Primero crea un archivo de prueba:

```bash
echo "Este es un mensaje secreto" > archivo.txt
```

Luego cifra el archivo y despues descifralo:

```bash
python3 main.py encrypt archivo.txt archivo.txt.enc aes.key
python3 main.py decrypt archivo.txt.enc archivo_descifrado.txt aes.key
```

Estos comandos sirven para probar el cifrado sin conectarse al FTP.

Para verificar que funciono, compara el archivo original con el archivo
descifrado:

```bash
cat archivo_descifrado.txt
diff archivo.txt archivo_descifrado.txt
```

Si `diff` no muestra nada, significa que ambos archivos son iguales y la prueba
funciono correctamente.

Tambien puedes revisar que el archivo cifrado no se vea como texto legible:

```bash
cat archivo.txt.enc
```

Ese contenido debe verse como caracteres raros, porque ya esta cifrado.

## 5 Subir cifrado al FTP

```bash
python3 main.py upload --host IP_DEL_SERVIDOR --user ftpuser archivo.txt --key-file aes.key --remote-name archivo.txt.enc
```

El programa pedira la contraseña FTP sin mostrarla en pantalla.

Para el laboratorio, la contraseña FTP indicada en el enunciado es:

```text
ftp123
```

Tambien se puede pasar la contraseña FTP como argumento, aunque no es recomendado
porque puede quedar visible en el historial de la terminal:

```bash
python3 main.py upload --host IP_DEL_SERVIDOR --user ftpuser --ftp-password ftp123 archivo.txt --key-file aes.key --remote-name archivo.txt.enc
```

## 6 Descargar y descifrar desde el FTP

```bash
python3 main.py download --host IP_DEL_SERVIDOR --user ftpuser archivo.txt.enc archivo_descifrado.txt --key-file aes.key
```

El archivo `archivo_descifrado.txt` debe tener el mismo contenido que el archivo
original, siempre que se use la misma clave AES.

## 7 Opciones utiles

- `--remote-dir carpeta`: entra a una carpeta del FTP antes de subir o descargar.
- `--temp-file ruta`: define donde guardar temporalmente el archivo cifrado.
- `--delete-temp`: elimina el archivo cifrado temporal al terminar.

Ejemplo usando un archivo temporal y eliminandolo al terminar:

```bash
python3 main.py upload --host IP_DEL_SERVIDOR --user ftpuser archivo.txt --key-file aes.key --remote-name archivo.txt.enc --temp-file /tmp/archivo.txt.enc --delete-temp
```

## 8 Evidencia esperada en Wireshark

Antes de aplicar este programa, al transferir un archivo por FTP se puede observar
el contenido en texto plano dentro de la captura.

Despues de aplicar este programa, FTP sigue mostrando comandos y credenciales en
texto plano porque FTP no cifra la conexion. Sin embargo, el contenido del archivo
transferido ya no aparece legible, porque lo que viaja por la red es el archivo
cifrado.

Esta solucion protege el contenido del archivo, pero no reemplaza FTPS o SFTP.
Para proteger tambien credenciales, comandos y metadatos de la conexion, se debe
usar cifrado a nivel de servicio como pide la fase 3 del laboratorio.
