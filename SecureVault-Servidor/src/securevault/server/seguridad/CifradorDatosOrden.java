/**
 *
 * @author daniel
 */
package securevault.server.seguridad;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;
import securevault.comun.cifrado.CifradorAesGcm;
import securevault.comun.cifrado.ExcepcionCifrado;
import securevault.comun.dominio.DocumentoRespaldo;
import securevault.comun.dominio.DocumentosRespaldo;
import securevault.comun.dominio.Folio;
import securevault.comun.dominio.UsuarioId;





public final class CifradorDatosOrden implements AutoCloseable {

    public enum Campo {
        MONTO(16),
        BENEFICIARIO(160 * 4),
        DESCRIPCION(1000 * 4),
        MOTIVO_DECISION(500 * 4),
        DOCUMENTO_NOMBRE(255 * 4),
        DOCUMENTO_TIPO_MIME(100),
        DOCUMENTO_CONTENIDO(DocumentoRespaldo.TAMANO_MAXIMO_BYTES);

        private final int maximoDatosBytes;

        Campo(int maximoDatosBytes) {
            this.maximoDatosBytes = maximoDatosBytes;
        }
    }

    private static final String FORMATO_CONTEXTO =
            "SECUREVAULT-ORDEN-ALMACENAMIENTO-1";
    private static final int SOBRECARGA_CIFRADO_BYTES = 12 + 16;

    private final CifradorAesGcm cifrador = new CifradorAesGcm();
    private final byte[] llaveAlmacenamiento;
    private boolean cerrado;

    public CifradorDatosOrden(byte[] llaveAlmacenamiento) {
        Objects.requireNonNull(llaveAlmacenamiento,
                "La llave de almacenamiento es obligatoria.");
        if (llaveAlmacenamiento.length != CifradorAesGcm.TAMANO_LLAVE_BYTES) {
            throw new IllegalArgumentException(
                    "La llave de almacenamiento debe medir 32 bytes.");
        }
        this.llaveAlmacenamiento = llaveAlmacenamiento.clone();
    }

    public synchronized byte[] cifrarCampo(
            Folio folio,
            UsuarioId solicitanteId,
            Campo campo,
            byte[] contenidoOriginal) throws ExcepcionCifrado {

        comprobarAbierto();
        byte[] contexto = crearContexto(folio, solicitanteId, campo);
        Objects.requireNonNull(contenidoOriginal,
                "El contenido del campo es obligatorio.");
        if (contenidoOriginal.length == 0
                || contenidoOriginal.length > campo.maximoDatosBytes) {
            throw new IllegalArgumentException(
                    "El tamaño del contenido no es válido para " + campo.name());
        }

        return cifrador.cifrar(llaveAlmacenamiento, contenidoOriginal, contexto);
    }

    public synchronized byte[] descifrarCampo(
            Folio folio,
            UsuarioId solicitanteId,
            Campo campo,
            byte[] contenidoCifrado) throws ExcepcionCifrado {

        comprobarAbierto();
        byte[] contexto = crearContexto(folio, solicitanteId, campo);
        Objects.requireNonNull(contenidoCifrado,
                "El contenido cifrado es obligatorio.");
        if (contenidoCifrado.length <= SOBRECARGA_CIFRADO_BYTES
                || contenidoCifrado.length
                    > campo.maximoDatosBytes + SOBRECARGA_CIFRADO_BYTES) {
            throw new ExcepcionCifrado(
                    "El tamaño del contenido cifrado no es válido para " + campo.name());
        }

        return cifrador.descifrar(llaveAlmacenamiento, contenidoCifrado, contexto);
    }

    public synchronized byte[] cifrarCampoDocumento(
            Folio folio, UsuarioId solicitanteId, Campo campo,
            int indiceDocumento, int cantidadDocumentos, byte[] contenidoOriginal)
            throws ExcepcionCifrado {
        comprobarAbierto();
        validarDocumento(campo, indiceDocumento, cantidadDocumentos);
        if (cantidadDocumentos == 1) {
            return cifrarCampo(folio, solicitanteId, campo, contenidoOriginal);
        }
        Objects.requireNonNull(contenidoOriginal, "El contenido del campo es obligatorio.");
        if (contenidoOriginal.length == 0 || contenidoOriginal.length > campo.maximoDatosBytes) {
            throw new IllegalArgumentException("El tamaño del contenido no es válido para " + campo.name());
        }
        return cifrador.cifrar(llaveAlmacenamiento, contenidoOriginal,
                crearContextoDocumento(folio, solicitanteId, campo, indiceDocumento, cantidadDocumentos));
    }

    public synchronized byte[] descifrarCampoDocumento(
            Folio folio, UsuarioId solicitanteId, Campo campo,
            int indiceDocumento, int cantidadDocumentos, byte[] contenidoCifrado)
            throws ExcepcionCifrado {
        comprobarAbierto();
        validarDocumento(campo, indiceDocumento, cantidadDocumentos);
        if (cantidadDocumentos == 1) {
            return descifrarCampo(folio, solicitanteId, campo, contenidoCifrado);
        }
        Objects.requireNonNull(contenidoCifrado, "El contenido cifrado es obligatorio.");
        if (contenidoCifrado.length <= SOBRECARGA_CIFRADO_BYTES
                || contenidoCifrado.length > campo.maximoDatosBytes + SOBRECARGA_CIFRADO_BYTES) {
            throw new ExcepcionCifrado("El tamaño del contenido cifrado no es válido para " + campo.name());
        }
        return cifrador.descifrar(llaveAlmacenamiento, contenidoCifrado,
                crearContextoDocumento(folio, solicitanteId, campo, indiceDocumento, cantidadDocumentos));
    }

    private static void validarDocumento(Campo campo, int indice, int cantidad) {
        Objects.requireNonNull(campo, "El campo es obligatorio.");
        if (campo != Campo.DOCUMENTO_NOMBRE && campo != Campo.DOCUMENTO_TIPO_MIME
                && campo != Campo.DOCUMENTO_CONTENIDO) {
            throw new IllegalArgumentException("Se requiere un campo de documento.");
        }
        if (cantidad < 1 || cantidad > DocumentosRespaldo.CANTIDAD_MAXIMA
                || indice < 0 || indice >= cantidad) {
            throw new IllegalArgumentException("La posición o cantidad de documentos no es válida.");
        }
    }

    private static byte[] crearContextoDocumento(Folio folio, UsuarioId solicitanteId,
            Campo campo, int indice, int cantidad) {
        Objects.requireNonNull(folio, "El folio es obligatorio.");
        Objects.requireNonNull(solicitanteId, "El solicitante es obligatorio.");
        String contexto = "SECUREVAULT-ORDEN-ALMACENAMIENTO-2|" + folio.getNumeroFolio()
                + "|" + solicitanteId.getIdentificadorUsuario() + "|" + campo.name()
                + "|" + cantidad + "|" + indice;
        return contexto.getBytes(StandardCharsets.US_ASCII);
    }

    private static byte[] crearContexto(
            Folio folio, UsuarioId solicitanteId, Campo campo) {

        Objects.requireNonNull(folio, "El folio es obligatorio.");
        Objects.requireNonNull(solicitanteId, "El solicitante es obligatorio.");
        Objects.requireNonNull(campo, "El campo es obligatorio.");

        String contexto = FORMATO_CONTEXTO + "|" + folio.getNumeroFolio()
                + "|" + solicitanteId.getIdentificadorUsuario()
                + "|" + campo.name();
        return contexto.getBytes(StandardCharsets.US_ASCII);
    }

    private void comprobarAbierto() {
        if (cerrado) {
            throw new IllegalStateException("El cifrador de órdenes está cerrado.");
        }
    }

    @Override
    public synchronized void close() {
        Arrays.fill(llaveAlmacenamiento, (byte) 0);
        cerrado = true;
    }
}
