/**
 *
 * @author daniel
 */
package securevault.server.herramientas;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.channels.Channels;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.Objects;
import securevault.comun.cifrado.CifradorAesGcm;





public final class GeneradorLlaveAlmacenamiento {

    private GeneradorLlaveAlmacenamiento() {
    }

    public static void main(String[] args) throws IOException {
        if (args.length > 1) {
            throw new IllegalArgumentException(
                    "Indica únicamente la ruta del archivo de llave, o ningún argumento.");
        }

        Path rutaLlave = args.length == 1
                ? Paths.get(args[0])
                : Paths.get(System.getProperty("user.home"), "Documents",
                        "SecureVault-config", "ordenes-aes.key");

        try {
            generarArchivo(rutaLlave);
            System.out.println("Archivo de llave AES creado correctamente.");
            System.out.println("Ruta: " + rutaLlave.toAbsolutePath().normalize());
            System.out.println("Tamaño: 32 bytes. Conserva esta misma llave entre reinicios.");
        } catch (FileAlreadyExistsException excepcion) {
            System.out.println("El archivo ya existe y no se reemplazó.");
            System.out.println("Ruta: " + rutaLlave.toAbsolutePath().normalize());
        }
    }

    public static void generarArchivo(Path rutaLlave) throws IOException {
        Objects.requireNonNull(rutaLlave, "La ruta de la llave es obligatoria.");
        Path destino = rutaLlave.toAbsolutePath().normalize();
        Files.createDirectories(destino.getParent());

        FileAttribute<?>[] permisos =
                Files.getFileStore(destino.getParent()).supportsFileAttributeView("posix")
                ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(
                        PosixFilePermissions.fromString("rw-------"))}
                : new FileAttribute<?>[0];

        byte[] llaveAlmacenamiento = new CifradorAesGcm().generarLlave();
        boolean archivoCreado = false;

        try {
            SeekableByteChannel canal = Files.newByteChannel(destino,
                    EnumSet.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
                    permisos);
            archivoCreado = true;

            try (OutputStream salida = Channels.newOutputStream(canal)) {
                salida.write(llaveAlmacenamiento);
            }
        } catch (IOException | RuntimeException excepcion) {
            if (archivoCreado) {
                try {
                    Files.deleteIfExists(destino);
                } catch (IOException excepcionLimpieza) {
                    excepcion.addSuppressed(excepcionLimpieza);
                }
            }
            throw excepcion;
        } finally {
            Arrays.fill(llaveAlmacenamiento, (byte) 0);
        }
    }
}

