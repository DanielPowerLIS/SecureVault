package securevault.cliente.operador;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Objects;
import securevault.comun.dominio.DocumentoRespaldo;

/**
 *
 * @author adair
 */
public final class LectorDocumentoRespaldo {

    public DocumentoRespaldo leer(Path archivoSeleccionado) throws IOException {
        Objects.requireNonNull(
                archivoSeleccionado, "Selecciona un documento de respaldo.");

        if (!Files.isRegularFile(archivoSeleccionado)) {
            throw new IOException("No se encontró el documento seleccionado.");
        }

        if (Files.size(archivoSeleccionado) > DocumentoRespaldo.TAMANO_MAXIMO_BYTES) {
            throw new IllegalArgumentException(
                    "El documento de respaldo no puede superar 512 KiB.");
        }

        byte[] bufferLectura = new byte[DocumentoRespaldo.TAMANO_MAXIMO_BYTES + 1];
        byte[] contenidoDocumento = null;

        try (InputStream entrada = Files.newInputStream(archivoSeleccionado)) {
            int totalLeido = 0;

            while (totalLeido < bufferLectura.length) {
                int cantidadLeida = entrada.read(bufferLectura, totalLeido,
                        bufferLectura.length - totalLeido);

                if (cantidadLeida == -1) {
                    break;
                }

                totalLeido += cantidadLeida;
            }

            if (totalLeido == 0) {
                throw new IllegalArgumentException(
                        "El documento de respaldo no puede estar vacío.");
            }

            if (totalLeido > DocumentoRespaldo.TAMANO_MAXIMO_BYTES) {
                throw new IllegalArgumentException(
                        "El documento de respaldo no puede superar 512 KiB.");
            }

            contenidoDocumento = Arrays.copyOf(bufferLectura, totalLeido);

            return new DocumentoRespaldo(
                    archivoSeleccionado.getFileName().toString(),
                    obtenerTipoMime(archivoSeleccionado),
                    contenidoDocumento);

        } finally {
            Arrays.fill(bufferLectura, (byte) 0);

            if (contenidoDocumento != null) {
                Arrays.fill(contenidoDocumento, (byte) 0);
            }
        }
    }

    private String obtenerTipoMime(Path archivo) {
        try {
            String tipoMime = Files.probeContentType(archivo);

            if (tipoMime != null && !tipoMime.trim().isEmpty()) {
                return tipoMime;
            }
        } catch (IOException excepcion) {
            return "application/octet-stream";
        }

        return "application/octet-stream";
    }
}
