package securevault.cliente.operador;

import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.util.Arrays;
import java.util.Collections;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import securevault.cliente.red.ConexionServidor;
import securevault.cliente.seguridad.AlmacenLlavesUsuario;
import securevault.cliente.seguridad.FirmadorOrden;
import securevault.cliente.seguridad.SesionUsuario;
import securevault.comun.dominio.Beneficiario;
import securevault.comun.dominio.Descripcion;
import securevault.comun.dominio.DocumentoRespaldo;
import securevault.comun.dominio.DocumentosRespaldo;
import securevault.comun.dominio.Folio;
import securevault.comun.dominio.Monto;
import securevault.comun.protocolo.CamposOrden;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;

/**
 *
 * @author adair
 */
public final class ServicioRegistroOrden {

    private final ConexionServidor conexion;

    public ServicioRegistroOrden(ConexionServidor conexion) {
        this.conexion = Objects.requireNonNull(
                conexion, "La conexión con el servidor es obligatoria.");
    }

    public Mensaje registrar(
            SesionUsuario sesion, Path archivoFirma, char[] contrasenaArchivo,
            Monto monto, Beneficiario beneficiario, Descripcion descripcion,
            DocumentoRespaldo documento) throws IOException, GeneralSecurityException {
        try {
            return registrarInterno(sesion, archivoFirma, contrasenaArchivo, monto,
                    beneficiario, descripcion,
                    new DocumentosRespaldo(Collections.singletonList(documento)), false);
        } finally {
            if (contrasenaArchivo != null) {
                Arrays.fill(contrasenaArchivo, '\0');
            }
        }
    }

    public Mensaje registrarConDocumentos(
            SesionUsuario sesion, Path archivoFirma, char[] contrasenaArchivo,
            Monto monto, Beneficiario beneficiario, Descripcion descripcion,
            DocumentosRespaldo documentos) throws IOException, GeneralSecurityException {
        return registrarInterno(sesion, archivoFirma, contrasenaArchivo,
                monto, beneficiario, descripcion, documentos, true);
    }

    private Mensaje registrarInterno(
            SesionUsuario sesion, Path archivoFirma, char[] contrasenaArchivo,
            Monto monto, Beneficiario beneficiario, Descripcion descripcion,
            DocumentosRespaldo documentos, boolean usarCamposNumerados)
            throws IOException, GeneralSecurityException {
        byte[] firmaSolicitante = null;
        try {
            validarSesion(sesion);
            Objects.requireNonNull(archivoFirma, "El archivo de firma es obligatorio.");
            Objects.requireNonNull(monto, "El monto es obligatorio.");
            Objects.requireNonNull(beneficiario, "El beneficiario es obligatorio.");
            Objects.requireNonNull(descripcion, "La descripción es obligatoria.");
            Objects.requireNonNull(documentos, "Los documentos de respaldo son obligatorios.");

            KeyPair llavesUsuario = new AlmacenLlavesUsuario()
                    .cargar(archivoFirma, contrasenaArchivo);
            firmaSolicitante = new FirmadorOrden().firmarRegistroConDocumentos(
                    sesion.getUsuarioId(), monto, beneficiario, descripcion,
                    documentos, llavesUsuario.getPrivate());

            Map<String, String> campos = new LinkedHashMap<>();
            campos.put(Mensaje.CAMPO_TOKEN, sesion.getTokenSesion());
            campos.put(CamposOrden.CAMPO_MONTO, monto.toString());
            campos.put(CamposOrden.CAMPO_BENEFICIARIO, beneficiario.getNombreBeneficiario());
            campos.put(CamposOrden.CAMPO_DESCRIPCION, descripcion.getDetalleOperacion());
            campos.put(CamposOrden.CAMPO_FIRMA_SOLICITANTE,
                    Base64.getEncoder().encodeToString(firmaSolicitante));
            if (usarCamposNumerados) {
                campos.put(CamposOrden.CAMPO_CANTIDAD_DOCUMENTOS,
                        Integer.toString(documentos.getCantidad()));
                for (int indice = 0; indice < documentos.getCantidad(); indice++) {
                    agregarDocumento(campos, CamposOrden.prefijoDocumento(indice),
                            documentos.getDocumentos().get(indice));
                }
            } else {
                agregarDocumento(campos, "", documentos.getDocumentos().get(0));
            }

            Mensaje peticion = new Mensaje(TipoMensaje.REGISTRAR_ORDEN, campos);
            validarSesion(sesion);
            final Mensaje respuesta;
            try {
                respuesta = conexion.enviar(peticion);
            } catch (IOException | RuntimeException excepcion) {
                throw new ExcepcionRegistroNoConfirmado(excepcion);
            }
            return validarRespuesta(respuesta);
        } finally {
            if (contrasenaArchivo != null) {
                Arrays.fill(contrasenaArchivo, '\0');
            }
            if (firmaSolicitante != null) {
                Arrays.fill(firmaSolicitante, (byte) 0);
            }
        }
    }

    private static void agregarDocumento(Map<String, String> campos,
            String prefijo, DocumentoRespaldo documento) {
        byte[] contenido = documento.getContenidoArchivo();
        try {
            campos.put(prefijo + CamposOrden.CAMPO_DOCUMENTO_NOMBRE, documento.getNombreArchivo());
            campos.put(prefijo + CamposOrden.CAMPO_DOCUMENTO_TIPO_MIME, documento.getTipoMime());
            campos.put(prefijo + CamposOrden.CAMPO_DOCUMENTO_CONTENIDO,
                    Base64.getEncoder().encodeToString(contenido));
        } finally {
            Arrays.fill(contenido, (byte) 0);
        }
    }

    private static void validarSesion(SesionUsuario sesion) {
        Objects.requireNonNull(sesion, "La sesión es obligatoria.");
        if (!"OPERADOR".equals(sesion.getRol().getCodigoRol())) {
            throw new IllegalArgumentException(
                    "Se requiere una sesión de operador para registrar órdenes.");
        }
        if (sesion.haExpirado()) {
            throw new IllegalStateException(
                    "La sesión venció. Inicia sesión de nuevo.");
        }
    }

    private static Mensaje validarRespuesta(Mensaje respuesta)
            throws ExcepcionRegistroNoConfirmado {
        if (respuesta == null) {
            throw new ExcepcionRegistroNoConfirmado();
        }
        try {
            if (respuesta.esError()) {
                if (respuesta.getCampo(Mensaje.CAMPO_CODIGO_ERROR) == null) {
                    throw new ExcepcionRegistroNoConfirmado();
                }
                if (respuesta.getCodigoError() == CodigoError.ERROR_INTERNO) {
                    throw new ExcepcionRegistroNoConfirmado();
                }
                return respuesta;
            }
            if (respuesta.getTipo() != TipoMensaje.RESPUESTA_EXITOSA
                    || !"PENDIENTE".equals(respuesta.getCampo(CamposOrden.CAMPO_ESTADO))) {
                throw new ExcepcionRegistroNoConfirmado();
            }
            String numeroFolio = respuesta.getCampo(CamposOrden.CAMPO_ORDEN_ID);
            if (numeroFolio == null || !numeroFolio.matches("[0-9]{1,19}")) {
                throw new ExcepcionRegistroNoConfirmado();
            }
            new Folio(Long.parseLong(numeroFolio));
            return respuesta;
        } catch (IllegalArgumentException excepcion) {
            throw new ExcepcionRegistroNoConfirmado(excepcion);
        }
    }
}
