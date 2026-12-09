package securevault.cliente.operador;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.Objects;
import securevault.comun.dominio.DocumentoRespaldo;

/**
 *
 * @author adair
 */
public final class GuardadorDocumentoRespaldo {

    public void guardar(DocumentoRespaldo documento, Path destino) throws IOException {
        Objects.requireNonNull(documento, "El documento es obligatorio.");
        Objects.requireNonNull(destino, "La ruta de destino es obligatoria.");
        Path rutaDestino = destino.toAbsolutePath().normalize();
        if (rutaDestino.getParent() == null || rutaDestino.getFileName() == null) {
            throw new IllegalArgumentException("Selecciona un archivo de destino válido.");
        }
        Path temporal = Files.createTempFile(rutaDestino.getParent(), ".securevault-", ".tmp");
        byte[] contenido = documento.getContenidoArchivo();
        IOException fallo = null;
        try {
            Files.write(temporal, contenido, StandardOpenOption.WRITE,
                    StandardOpenOption.TRUNCATE_EXISTING);
            Files.move(temporal, rutaDestino);
        } catch (IOException excepcion) {
            fallo = excepcion;
            throw excepcion;
        } finally {
            Arrays.fill(contenido, (byte) 0);
            try {
                Files.deleteIfExists(temporal);
            } catch (IOException limpieza) {
                if (fallo != null) {
                    fallo.addSuppressed(limpieza);
                } else {
                    throw limpieza;
                }
            }
        }
    }
}
