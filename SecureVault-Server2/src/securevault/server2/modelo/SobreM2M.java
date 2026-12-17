/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package securevault.server2.modelo;

/**
 * DTO de la trama 2 de Proxy a Core
 * Envuelve la trama opaca del cliente y la autentica con HmacSHA256 (PSK).
 * @author endri
 */
public class SobreM2M {
    
    private String accessKeyId;
    private long timestamp;
    private String mensajeOriginal;
    private String firmaHmacSHA256;

    public SobreM2M() {
    }

    public SobreM2M(String accessKeyId, long timestamp, String mensajeOriginal, String firmaHmacSHA256) {
        this.accessKeyId = accessKeyId;
        this.timestamp = timestamp;
        this.mensajeOriginal = mensajeOriginal;
        this.firmaHmacSHA256 = firmaHmacSHA256;
    }

    public String getAccessKeyId() {
        return accessKeyId;
    }

    public void setAccessKeyId(String accessKeyId) {
        this.accessKeyId = accessKeyId;
    }

    public long getTimestamp() {
        return timestamp;
    }

    public void setTimestamp(long timestamp) {
        this.timestamp = timestamp;
    }

    public String getMensajeOriginal() {
        return mensajeOriginal;
    }

    public void setMensajeOriginal(String mensajeOriginal) {
        this.mensajeOriginal = mensajeOriginal;
    }

    public String getFirmaHmacSHA256() {
        return firmaHmacSHA256;
    }

    public void setFirmaHmacSHA256(String firmaHmacSHA256) {
        this.firmaHmacSHA256 = firmaHmacSHA256;
    }
    
    public String obtenerCadenaCanonica() {
        return accessKeyId + "|" + timestamp + "|" + mensajeOriginal;
    }
    
}
