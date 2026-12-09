package securevault.comun.dominio;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 *
 * @author adair
 */
public final class DocumentosRespaldo {

    public static final int CANTIDAD_MAXIMA = 5;

    private final List<DocumentoRespaldo> documentos;
    private final int tamanoTotalBytes;

    public DocumentosRespaldo(List<DocumentoRespaldo> documentosSeleccionados) {
        Objects.requireNonNull(documentosSeleccionados,
                "La lista de documentos de respaldo es obligatoria.");

        List<DocumentoRespaldo> documentosValidados =
                new ArrayList<>(documentosSeleccionados);

        if (documentosValidados.isEmpty()
                || documentosValidados.size() > CANTIDAD_MAXIMA) {
            throw new IllegalArgumentException(
                    "La orden debe incluir entre 1 y 5 documentos de respaldo.");
        }

        int totalBytes = 0;
        for (DocumentoRespaldo documento : documentosValidados) {
            Objects.requireNonNull(documento,
                    "La lista no puede contener documentos nulos.");
            totalBytes += documento.getTamanoBytes();
        }

        this.documentos = Collections.unmodifiableList(documentosValidados);
        this.tamanoTotalBytes = totalBytes;
    }

    public List<DocumentoRespaldo> getDocumentos() {
        return documentos;
    }

    public int getCantidad() {
        return documentos.size();
    }

    public int getTamanoTotalBytes() {
        return tamanoTotalBytes;
    }
}
