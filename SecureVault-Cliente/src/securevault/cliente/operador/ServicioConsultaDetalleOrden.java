package securevault.cliente.operador;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import securevault.cliente.red.ConexionServidor;
import securevault.cliente.seguridad.SesionUsuario;
import securevault.cliente.seguridad.VerificadorDetalleOrden;
import securevault.comun.dominio.Beneficiario;
import securevault.comun.dominio.Descripcion;
import securevault.comun.dominio.DetalleOrden;
import securevault.comun.dominio.DocumentoRespaldo;
import securevault.comun.dominio.DocumentosRespaldo;
import securevault.comun.dominio.EstadoOrden;
import securevault.comun.dominio.Folio;
import securevault.comun.dominio.Monto;
import securevault.comun.dominio.ResumenOrden;
import securevault.comun.dominio.UsuarioId;
import securevault.comun.protocolo.CamposOrden;
import securevault.comun.protocolo.CodigoError;
import securevault.comun.protocolo.Mensaje;
import securevault.comun.protocolo.TipoMensaje;

/**
 *
 * @author adair
 */
public final class ServicioConsultaDetalleOrden {

    private final ConexionServidor conexion;

    public ServicioConsultaDetalleOrden(ConexionServidor conexion) {
        this.conexion = Objects.requireNonNull(
                conexion, "La conexión con el servidor es obligatoria.");
    }

    public DetalleOrden consultarPropio(SesionUsuario sesion, Folio folio) throws IOException {
        return consultar(sesion, folio, false);
    }

    public DetalleOrden consultarPendiente(SesionUsuario sesion, Folio folio) throws IOException {
        return consultar(sesion, folio, true);
    }

    private DetalleOrden consultar(SesionUsuario sesion, Folio folio, boolean soloPendientes)
            throws IOException {
        Objects.requireNonNull(sesion, "La sesión es obligatoria.");
        Objects.requireNonNull(folio, "El folio es obligatorio.");
        String rolPermitido = soloPendientes ? "AUTORIZADOR" : "OPERADOR";
        if (!rolPermitido.equals(sesion.getRol().getCodigoRol())) {
            throw new IllegalArgumentException("La sesión no permite realizar esta consulta de detalle.");
        }
        if (sesion.haExpirado()) {
            throw new IllegalStateException("La sesión venció. Inicia sesión de nuevo.");
        }
        Map<String, String> campos = new LinkedHashMap<>();
        campos.put(Mensaje.CAMPO_TOKEN, sesion.getTokenSesion());
        campos.put(CamposOrden.CAMPO_ORDEN_ID, folio.toString());
        Mensaje respuesta = conexion.enviar(new Mensaje(TipoMensaje.CONSULTAR_DETALLE_ORDEN, campos));
        if (respuesta == null) {
            throw new IOException("No se recibió el detalle de la orden.");
        }
        try {
            if (respuesta.esError()) {
                if (!respuesta.getCampos().keySet().equals(
                        Collections.singleton(Mensaje.CAMPO_CODIGO_ERROR))) {
                    throw new IOException("La respuesta de error del detalle no es válida.");
                }
                throw new ExcepcionConsultaOrdenes(CodigoError.valueOf(
                        leerCampo(respuesta, Mensaje.CAMPO_CODIGO_ERROR)));
            }
            if (respuesta.getTipo() != TipoMensaje.RESPUESTA_EXITOSA) {
                throw new IOException("El servidor devolvió un tipo de respuesta inesperado.");
            }
            return leerDetalle(respuesta, sesion, folio, soloPendientes);
        } catch (IllegalArgumentException | GeneralSecurityException excepcion) {
            throw new IOException("El detalle recibido contiene datos inválidos o una firma no verificable.",
                    excepcion);
        }
    }

    private static DetalleOrden leerDetalle(Mensaje respuesta, SesionUsuario sesion,
            Folio folio, boolean soloPendientes)
            throws IOException, GeneralSecurityException {
        boolean numerados = respuesta.tieneCampo(CamposOrden.CAMPO_CANTIDAD_DOCUMENTOS);
        int cantidad = 1;
        if (numerados) {
            String cantidadTexto = leerCampo(respuesta, CamposOrden.CAMPO_CANTIDAD_DOCUMENTOS);
            if (!cantidadTexto.matches("[1-5]")) {
                throw new IOException("El detalle debe contener entre uno y cinco documentos.");
            }
            cantidad = Integer.parseInt(cantidadTexto);
        }
        validarCampos(respuesta, cantidad, numerados);
        UsuarioId solicitante = new UsuarioId(leerNumero(respuesta, CamposOrden.CAMPO_SOLICITANTE_ID));
        Folio folioRecibido = new Folio(leerNumero(respuesta, CamposOrden.CAMPO_ORDEN_ID));
        boolean esPropia = solicitante.getIdentificadorUsuario()
                == sesion.getUsuarioId().getIdentificadorUsuario();
        if ((soloPendientes ? esPropia : !esPropia)
                || folioRecibido.getNumeroFolio() != folio.getNumeroFolio()) {
            throw new IOException("El detalle recibido no corresponde a la consulta permitida.");
        }
        EstadoOrden estado = EstadoOrden.valueOf(leerCampo(respuesta, CamposOrden.CAMPO_ESTADO));
        if (soloPendientes && estado != EstadoOrden.PENDIENTE) {
            throw new IOException("La orden recibida ya no está pendiente.");
        }
        ResumenOrden resumen = new ResumenOrden(folioRecibido, solicitante,
                leerCampo(respuesta, CamposOrden.CAMPO_NOMBRE_SOLICITANTE),
                new Monto(leerCampo(respuesta, CamposOrden.CAMPO_MONTO)),
                new Beneficiario(leerCampo(respuesta, CamposOrden.CAMPO_BENEFICIARIO)),
                new Descripcion(leerCampo(respuesta, CamposOrden.CAMPO_DESCRIPCION)),
                estado,
                leerNumero(respuesta, CamposOrden.CAMPO_FECHA_CREACION_EPOCH_MS));
        List<DocumentoRespaldo> documentos = new ArrayList<>();
        for (int indice = 0; indice < cantidad; indice++) {
            documentos.add(leerDocumento(respuesta, numerados ? CamposOrden.prefijoDocumento(indice) : ""));
        }
        byte[] firma = null;
        byte[] publica = null;
        try {
            firma = leerBytes(respuesta, CamposOrden.CAMPO_FIRMA_SOLICITANTE, 256, 512);
            publica = leerBytes(respuesta, CamposOrden.CAMPO_LLAVE_PUBLICA, 1, 1024);
            DetalleOrden detalle = DetalleOrden.conDocumentos(resumen,
                    new DocumentosRespaldo(documentos), firma, publica);
            if (!new VerificadorDetalleOrden().verificar(detalle)) {
                throw new IOException("La firma digital del detalle de la orden no es válida.");
            }
            return detalle;
        } finally {
            if (firma != null) { Arrays.fill(firma, (byte) 0); }
            if (publica != null) { Arrays.fill(publica, (byte) 0); }
        }
    }

    private static DocumentoRespaldo leerDocumento(Mensaje respuesta, String prefijo) throws IOException {
        byte[] contenido = null;
        byte[] hashRecibido = null;
        byte[] hashCalculado = null;
        try {
            contenido = leerBytes(respuesta, prefijo + CamposOrden.CAMPO_DOCUMENTO_CONTENIDO,
                    1, DocumentoRespaldo.TAMANO_MAXIMO_BYTES);
            hashRecibido = leerBytes(respuesta, prefijo + CamposOrden.CAMPO_DOCUMENTO_HASH, 32, 32);
            DocumentoRespaldo documento = new DocumentoRespaldo(
                    leerCampo(respuesta, prefijo + CamposOrden.CAMPO_DOCUMENTO_NOMBRE),
                    leerCampo(respuesta, prefijo + CamposOrden.CAMPO_DOCUMENTO_TIPO_MIME), contenido);
            hashCalculado = documento.getHashArchivo();
            if (!MessageDigest.isEqual(hashRecibido, hashCalculado)) {
                throw new IOException("El contenido de un documento no coincide con su hash.");
            }
            return documento;
        } finally {
            if (contenido != null) { Arrays.fill(contenido, (byte) 0); }
            if (hashRecibido != null) { Arrays.fill(hashRecibido, (byte) 0); }
            if (hashCalculado != null) { Arrays.fill(hashCalculado, (byte) 0); }
        }
    }

    private static void validarCampos(Mensaje respuesta, int cantidad, boolean numerados) throws IOException {
        Set<String> esperados = new HashSet<>(Arrays.asList(CamposOrden.CAMPO_ORDEN_ID,
                CamposOrden.CAMPO_SOLICITANTE_ID, CamposOrden.CAMPO_NOMBRE_SOLICITANTE, CamposOrden.CAMPO_MONTO,
                CamposOrden.CAMPO_BENEFICIARIO, CamposOrden.CAMPO_DESCRIPCION,
                CamposOrden.CAMPO_ESTADO, CamposOrden.CAMPO_FECHA_CREACION_EPOCH_MS,
                CamposOrden.CAMPO_FIRMA_SOLICITANTE, CamposOrden.CAMPO_LLAVE_PUBLICA));
        if (numerados) { esperados.add(CamposOrden.CAMPO_CANTIDAD_DOCUMENTOS); }
        for (int indice = 0; indice < cantidad; indice++) {
            String prefijo = numerados ? CamposOrden.prefijoDocumento(indice) : "";
            esperados.add(prefijo + CamposOrden.CAMPO_DOCUMENTO_NOMBRE);
            esperados.add(prefijo + CamposOrden.CAMPO_DOCUMENTO_TIPO_MIME);
            esperados.add(prefijo + CamposOrden.CAMPO_DOCUMENTO_CONTENIDO);
            esperados.add(prefijo + CamposOrden.CAMPO_DOCUMENTO_HASH);
        }
        if (!respuesta.getCampos().keySet().equals(esperados)) {
            throw new IOException("Los campos del detalle están incompletos o no corresponden al formato esperado.");
        }
    }

    private static byte[] leerBytes(Mensaje respuesta, String campo, int minimo, int maximo)
            throws IOException {
        String codificado = leerCampo(respuesta, campo);
        if (codificado.length() > 4 * ((maximo + 2) / 3)) {
            throw new IOException("Un dato binario del detalle supera el tamaño permitido.");
        }
        byte[] contenido = Base64.getDecoder().decode(codificado);
        if (contenido.length < minimo || contenido.length > maximo) {
            Arrays.fill(contenido, (byte) 0);
            throw new IOException("Un dato binario del detalle tiene un tamaño inválido.");
        }
        return contenido;
    }

    private static String leerCampo(Mensaje respuesta, String campo) throws IOException {
        String contenido = respuesta.getCampo(campo);
        if (contenido == null) { throw new IOException("El detalle recibido está incompleto."); }
        return contenido;
    }

    private static long leerNumero(Mensaje respuesta, String campo) throws IOException {
        String numero = leerCampo(respuesta, campo);
        if (!numero.matches("[0-9]{1,19}")) {
            throw new IOException("El detalle contiene un número inválido.");
        }
        return Long.parseLong(numero);
    }
}
