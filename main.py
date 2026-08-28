import argparse
import getpass
from ftplib import FTP
from pathlib import Path

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes


# Firma que se guarda al inicio del archivo cifrado para reconocer su formato.
MAGIC = b"CIBERFTP1"

# Tamanos usados por AES en modo EAX.
#EAX utiliza NONCE que es un valor único para el cifrado. 
NONCE_SIZE = 16
# Tag de Autenticación. Este tag permite saber si alguien alteró el mensaje cifrado.
TAG_SIZE = 16
# Clave AES 
KEY_SIZE = 16
#tamaño de los bloques que se usan para la transferencia de archivos por FTP
CHUNK_SIZE = 64 * 1024


def generate_key(key_path: Path) -> None:
    # Genera una clave AES-128 aleatoria.
    key = get_random_bytes(KEY_SIZE)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.write_bytes(key)


def load_key(key_path: Path) -> bytes:
    # Lee la clave AES desde un archivo.
    key = key_path.read_bytes()
    if len(key) not in (16, 24, 32):
        raise ValueError("La clave AES debe tener 16, 24 o 32 bytes.")
    return key


def encrypt_file(input_path: Path, output_path: Path, key_path: Path) -> None:
    # Se lee el archivo original en bytes para poder cifrar cualquier tipo de archivo.
    data = input_path.read_bytes()

    # Se carga la clave AES compartida entre quien cifra y quien descifra.
    key = load_key(key_path)

    # El nonce debe ser unico para cada proceso de cifrado.
    nonce = get_random_bytes(NONCE_SIZE)

    # AES-EAX cifra y genera un tag de autenticacion.
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    encrypted_data, tag = cipher.encrypt_and_digest(data)

    # Se guarda: firma + nonce + tag + datos cifrados.
    # El nonce y el tag no son secretos; se necesitan para verificar y descifrar despues.
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(MAGIC + nonce + tag + encrypted_data)


def decrypt_file(input_path: Path, output_path: Path, key_path: Path) -> None:
    # Se lee el archivo cifrado completo.
    encrypted_file = input_path.read_bytes()
    header_size = len(MAGIC) + NONCE_SIZE + TAG_SIZE

    # Se valida que el archivo tenga la firma y el tamano minimo esperados.
    if len(encrypted_file) < header_size or not encrypted_file.startswith(MAGIC):
        raise ValueError("El archivo no tiene el formato cifrado esperado.")

    # Se separan las partes guardadas durante el cifrado.
    nonce_start = len(MAGIC)
    tag_start = nonce_start + NONCE_SIZE
    data_start = tag_start + TAG_SIZE

    nonce = encrypted_file[nonce_start:tag_start]
    tag = encrypted_file[tag_start:data_start]
    encrypted_data = encrypted_file[data_start:]
    key = load_key(key_path)

    # AES-EAX verifica la integridad antes de entregar el texto original.
    # Si la clave no coincide o el archivo fue modificado, lanza ValueError.
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    try:
        decrypted_data = cipher.decrypt_and_verify(encrypted_data, tag)
    except ValueError as exc:
        raise ValueError("No se pudo descifrar: contraseña incorrecta o archivo alterado.") from exc

    # 5. Se guarda el archivo recuperado.
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(decrypted_data)


def connect_ftp(args: argparse.Namespace) -> FTP:
    # Si no se envio la contrasena FTP como argumento, se pide sin mostrarla en pantalla.
    ftp_password = args.ftp_password
    if ftp_password is None:
        ftp_password = getpass.getpass("Contraseña FTP: ")

    # Se abre la conexion al servidor FTP y se inicia sesion.
    ftp = FTP(args.host, timeout=args.timeout)
    ftp.login(args.user, ftp_password)

    # Opcionalmente se entra a una carpeta remota antes de subir o descargar.
    if args.remote_dir:
        ftp.cwd(args.remote_dir)

    return ftp


def upload_file(args: argparse.Namespace) -> None:
    # Define el archivo local, el archivo temporal cifrado y el nombre remoto.
    input_path = Path(args.local_file)
    encrypted_path = Path(args.temp_file or f"{input_path.name}.enc")
    remote_name = args.remote_name or encrypted_path.name

    # Primero se cifra localmente; al FTP nunca se sube el archivo original.
    encrypt_file(input_path, encrypted_path, Path(args.key_file))

    # Luego se sube el archivo cifrado al servidor FTP en modo binario.
    with connect_ftp(args) as ftp:
        with encrypted_path.open("rb") as file:
            ftp.storbinary(f"STOR {remote_name}", file, blocksize=CHUNK_SIZE)

    # Si el usuario lo pide, se elimina el archivo cifrado temporal local.
    if args.delete_temp:
        encrypted_path.unlink()

    print(f"Archivo cifrado y subido como: {remote_name}")


def download_file(args: argparse.Namespace) -> None:
    # Define donde se guardara el archivo cifrado descargado y el archivo final descifrado.
    encrypted_path = Path(args.temp_file or args.remote_file)
    output_path = Path(args.output_file)

    # Primero se descarga desde el FTP el archivo que esta cifrado.
    with connect_ftp(args) as ftp:
        with encrypted_path.open("wb") as file:
            ftp.retrbinary(f"RETR {args.remote_file}", file.write, blocksize=CHUNK_SIZE)

    # Despues se descifra localmente para recuperar el archivo original.
    decrypt_file(encrypted_path, output_path, Path(args.key_file))

    # Si el usuario lo pide, se elimina el archivo cifrado temporal local.
    if args.delete_temp:
        encrypted_path.unlink()

    print(f"Archivo descargado y descifrado en: {output_path}")


def add_ftp_arguments(parser: argparse.ArgumentParser) -> None:
    # Argumentos comunes para los comandos que se conectan al FTP.
    parser.add_argument("--host", required=True, help="Servidor FTP.")
    parser.add_argument("--user", required=True, help="Usuario FTP.")
    parser.add_argument("--ftp-password", help="Contraseña FTP. Si se omite, se solicita de forma oculta.")
    parser.add_argument("--remote-dir", help="Directorio remoto donde subir o descargar el archivo.")
    parser.add_argument("--timeout", type=int, default=30, help="Tiempo máximo de conexión FTP en segundos.")


def build_parser() -> argparse.ArgumentParser:
    # argparse permite manejar varios comandos desde el mismo programa.
    parser = argparse.ArgumentParser(
        description="Cifra archivos antes de subirlos por FTP y los descifra al descargarlos."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Comando para generar la clave AES aleatoria que se usara al cifrar y descifrar.
    key_parser = subparsers.add_parser("generate-key", help="Generar una clave AES aleatoria.")
    key_parser.add_argument("key_file", help="Archivo donde se guardara la clave AES.")
    key_parser.set_defaults(func=run_generate_key)

    # Comando para cifrar un archivo local sin usar FTP.
    encrypt_parser = subparsers.add_parser("encrypt", help="Cifrar un archivo local.")
    encrypt_parser.add_argument("input_file", help="Archivo original.")
    encrypt_parser.add_argument("output_file", help="Archivo cifrado de salida.")
    encrypt_parser.add_argument("key_file", help="Archivo con la clave AES.")
    encrypt_parser.set_defaults(func=run_encrypt)

    # Comando para descifrar un archivo local sin usar FTP.
    decrypt_parser = subparsers.add_parser("decrypt", help="Descifrar un archivo local.")
    decrypt_parser.add_argument("input_file", help="Archivo cifrado.")
    decrypt_parser.add_argument("output_file", help="Archivo descifrado de salida.")
    decrypt_parser.add_argument("key_file", help="Archivo con la clave AES.")
    decrypt_parser.set_defaults(func=run_decrypt)

    # Comando completo: cifra el archivo y despues lo sube al FTP.
    upload_parser = subparsers.add_parser("upload", help="Cifrar y subir un archivo al FTP.")
    add_ftp_arguments(upload_parser)
    upload_parser.add_argument("local_file", help="Archivo local a cifrar y subir.")
    upload_parser.add_argument("--key-file", required=True, help="Archivo con la clave AES.")
    upload_parser.add_argument("--remote-name", help="Nombre del archivo cifrado en el FTP.")
    upload_parser.add_argument("--temp-file", help="Ruta temporal para guardar el archivo cifrado.")
    upload_parser.add_argument("--delete-temp", action="store_true", help="Eliminar el archivo temporal cifrado.")
    upload_parser.set_defaults(func=upload_file)

    # Comando completo: descarga el archivo cifrado y despues lo descifra.
    download_parser = subparsers.add_parser("download", help="Descargar y descifrar un archivo del FTP.")
    add_ftp_arguments(download_parser)
    download_parser.add_argument("remote_file", help="Nombre del archivo cifrado en el FTP.")
    download_parser.add_argument("output_file", help="Archivo local descifrado de salida.")
    download_parser.add_argument("--key-file", required=True, help="Archivo con la clave AES.")
    download_parser.add_argument("--temp-file", help="Ruta temporal para guardar el archivo cifrado descargado.")
    download_parser.add_argument("--delete-temp", action="store_true", help="Eliminar el archivo temporal cifrado.")
    download_parser.set_defaults(func=download_file)

    return parser


def run_generate_key(args: argparse.Namespace) -> None:
    # Punto de entrada del comando generate-key.
    generate_key(Path(args.key_file))
    print(f"Clave AES generada en: {args.key_file}")


def run_encrypt(args: argparse.Namespace) -> None:
    # Punto de entrada del comando encrypt.
    encrypt_file(Path(args.input_file), Path(args.output_file), Path(args.key_file))
    print(f"Archivo cifrado en: {args.output_file}")


def run_decrypt(args: argparse.Namespace) -> None:
    # Punto de entrada del comando decrypt.
    decrypt_file(Path(args.input_file), Path(args.output_file), Path(args.key_file))
    print(f"Archivo descifrado en: {args.output_file}")


def main() -> None:
    # Construye la interfaz de comandos y ejecuta la funcion asociada al comando elegido.
    parser = build_parser()
    args = parser.parse_args()

    # Muestra errores controlados sin imprimir trazas largas al usuario.
    try:
        args.func(args)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"Error: {exc}\n")


if __name__ == "__main__":
    main()
